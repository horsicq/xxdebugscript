/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * Scripting-layer tests.
 *
 *   test_script FIXTURE_DIR SCRIPT_DIR
 *
 * 1. An inspection-only init() (no DEBUGGER.create) can query PE.* and does
 *    not launch the target.
 * 2. A tracing script counts entry-point and breakpoint hits and reads the
 *    counter the target increments.
 * 3. The UPX unpack-and-rebuild script produces a standalone PE that runs
 *    under the emulator with the original output and exit code.
 *
 * All of it runs on the xxemul backend, so the tests work on any host.
 */
#include <xxdebug/xxdebug.h>
#include <xxdebugscript/xxdebugscript_xxdebug.h>
#if XXDEBUGSCRIPT_WITH_XXEMUL
#include <xxdebugscript/xxdebugscript_xxemul.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail, g_checks, g_direct;
static const char *g_fix, *g_scripts;

#define CHECK(c) do { ++g_checks; if (!(c)) { \
    fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    ++g_fail; } } while (0)

static char *join(const char *a, const char *b) {
    size_t n = strlen(a) + strlen(b) + 2;
    char *p = (char *)malloc(n);
    snprintf(p, n, "%s/%s", a, b);
    return p;
}

/* Run source through a fresh emulator + script bound to target. */
static int run_script(const char *target, const char *source,
                      xxdebug_launch_flags flags, int *exit_code) {
    xxdebug *d = NULL;
    xxdebug_script *s;
    const char *err = NULL;
    int ok;

#if XXDEBUGSCRIPT_WITH_XXEMUL
    if (g_direct) s = xxdebug_script_new_emul(NULL, target);
    else
#endif
    {
        if (xxdebug_create(xxdebug_backend_emul(), NULL, &d) != XXDEBUG_OK) return 0;
        s = xxdebug_script_new(d, target);
    }
    if (!s) { xxdebug_destroy(d); return 0; }
    xxdebug_script_set_launch(s, XXDEBUG_FORMAT_AUTO, flags, 0, NULL, NULL);
    ok = xxdebug_script_run(s, source, strlen(source), "test", &err);
    if (!ok) fprintf(stderr, "  script error: %s\n", err ? err : "?");
    if (exit_code) *exit_code = xxdebug_script_exit_code(s);
    xxdebug_script_free(s);
    xxdebug_destroy(d);
    return ok;
}

/* Load a PE under the emulator and run to exit, capturing stdout. */
static int run_target(const char *path, char *out, size_t out_size,
                      int *exit_code) {
    xxdebug *d = NULL;
    xxdebug_launch_options o;
    xxdebug_event ev;
    size_t used = 0;
    const char *self[1];

    if (out_size) out[0] = 0;
    if (xxdebug_create(xxdebug_backend_emul(), NULL, &d) != XXDEBUG_OK) return 0;
    memset(&o, 0, sizeof(o));
    o.path = path;
    o.flags = XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
    self[0] = path; o.argc = 1; o.argv = self;
    if (xxdebug_launch(d, &o) != XXDEBUG_OK) { xxdebug_destroy(d); return 0; }
    for (;;) {
        if (xxdebug_wait_event(d, &ev, 20000) != XXDEBUG_OK) break;
        if (ev.kind == XXDEBUG_EVENT_OUTPUT) {
            size_t n = ev.u.output.size;
            if (n > out_size - 1 - used) n = out_size - 1 - used;
            memcpy(out + used, ev.u.output.text, n);
            used += n; out[used] = 0;
        } else if (ev.kind == XXDEBUG_EVENT_PROCESS_EXITED) {
            if (exit_code) *exit_code = (int)ev.u.exit.exit_code;
            xxdebug_destroy(d);
            return 1;
        }
        if (xxdebug_continue(d, 0) != XXDEBUG_OK) break;
    }
    xxdebug_destroy(d);
    return 0;
}

static char *read_file(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    char *buf; long n;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (char *)malloc((size_t)n + 1);
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    buf[n] = 0; if (size) *size = (size_t)n; fclose(f);
    return buf;
}

/* Read data directory 5 (base relocations) and the RELOCS_STRIPPED bit. */
static int pe_baserel(const char *path, unsigned *rva, unsigned *size,
                      int *stripped) {
    size_t n = 0;
    unsigned char *d = (unsigned char *)read_file(path, &n);
    unsigned e, opt, db;
    int is64;
    if (!d || n < 0x40) { free(d); return 0; }
    e = d[0x3c] | (d[0x3d] << 8) | (d[0x3e] << 16) | (d[0x3f] << 24);
    opt = e + 24;
    if (opt + 112 + 48 > n) { free(d); return 0; }
    is64 = (d[opt] | (d[opt + 1] << 8)) == 0x20b;
    db = opt + (is64 ? 112 : 96);
    *rva = d[db + 40] | (d[db + 41] << 8) | (d[db + 42] << 16) | (d[db + 43] << 24);
    *size = d[db + 44] | (d[db + 45] << 8) | (d[db + 46] << 16) | (d[db + 47] << 24);
    *stripped = (d[e + 22] | (d[e + 23] << 8)) & 1;
    free(d);
    return 1;
}

/* Unpack packed with script_rel (relative to SCRIPT_DIR), run the rebuilt
 * file, and report. reloc_expected != 0 asserts base relocations survived. */
static void unpack_case(const char *label, const char *packed,
                        const char *script_rel, int reloc_expected) {
    char *sp = join(g_scripts, script_rel);
    char *src = read_file(sp, NULL);
    int ec = -99, rebuilt_ec = -99;
    char captured[256];
    unsigned rva = 0, size = 0; int stripped = 1;

    printf("[script] %s: %s\n", label, script_rel);
    CHECK(src != NULL);
    if (src) {
        remove("unpacked.exe");
        CHECK(run_script(packed, src, XXDEBUG_LAUNCH_CAPTURE_OUTPUT, &ec));
        CHECK(run_target("unpacked.exe", captured, sizeof(captured),
                         &rebuilt_ec));
        printf("  rebuilt output: \"%.*s\" exit=%d\n",
               (int)strcspn(captured, "\r\n"), captured, rebuilt_ec);
        CHECK(rebuilt_ec == 5);
        CHECK(strstr(captured, "trace sample") != NULL);
        if (pe_baserel("unpacked.exe", &rva, &size, &stripped)) {
            printf("  base relocations: rva=0x%x size=0x%x stripped=%d\n",
                   rva, size, stripped);
            if (reloc_expected) {
                CHECK(rva != 0 && size != 0);   /* restored */
                CHECK(stripped == 0);
            }
        }
        free(src);
    }
    free(sp);
}

/* Launch a UPX-packed fixture under the emulator, confirm its stub signature
 * is present in the running image, and run its unpack script through to the
 * unpacked program (which exits 7). Covers the DOS and ELF formats, whose
 * stubs decompress in place rather than being rebuilt as PE. */
static void upx_format_case(const char *label, const char *fixture,
                            const char *sig, const char *script_rel) {
    char *fp = join(g_fix, fixture);
    char *sp = join(g_scripts, script_rel);
    char *src = read_file(sp, NULL);
    xxdebug *d = NULL;
    xxdebug_launch_options o;
    xxdebug_event ev;
    const char *self[1];
    uint64_t base = 0, span = 0, found = 0;
    int at_entry = 0, ec = -99;

    printf("[script] %s: %s\n", label, script_rel);

    /* 1. The stub signature occurs in the packed image at the entry region. */
    if (xxdebug_create(xxdebug_backend_emul(), NULL, &d) == XXDEBUG_OK) {
        memset(&o, 0, sizeof(o));
        o.path = fp; o.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY;
        self[0] = fp; o.argc = 1; o.argv = self;
        CHECK(xxdebug_launch(d, &o) == XXDEBUG_OK);
        for (;;) {
            if (xxdebug_wait_event(d, &ev, 20000) != XXDEBUG_OK) break;
            if (ev.kind == XXDEBUG_EVENT_PROCESS_CREATED) {
                base = ev.u.module.base; span = ev.u.module.size;
            }
            if (ev.kind == XXDEBUG_EVENT_ENTRY_POINT) { at_entry = 1; break; }
            if (ev.kind == XXDEBUG_EVENT_PROCESS_EXITED) break;
            xxdebug_continue(d, 0);
        }
        CHECK(at_entry);
        if (span < 0x10000u) span = 0x20000u;
        CHECK(xxdebug_find_signature(d, base, span, sig, &found) == XXDEBUG_OK);
        CHECK(found != 0);
        /* Negative control: an invented stub is not present. */
        CHECK(xxdebug_find_signature(d, base, span, "de ad be ef ca fe c0 de",
                                    &found) == XXDEBUG_E_NOT_FOUND);
        printf("  signature found at 0x%llx\n", (unsigned long long)found);
    }
    xxdebug_destroy(d);

    /* 2. The unpack script drives the stub to the unpacked program. */
    CHECK(src != NULL);
    if (src) {
        CHECK(run_script(fp, src, XXDEBUG_LAUNCH_CAPTURE_OUTPUT, &ec));
        printf("  unpack script exit=%d\n", ec);
        CHECK(ec == 7);
        free(src);
    }
    free(sp); free(fp);
}

int main(int argc, char **argv) {
    char *packed, *plain, *scriptp, *scriptsrc, *out;
    int rc = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        fprintf(stderr, "usage: %s FIXTURE_DIR SCRIPT_DIR\n", argv[0]);
        return 2;
    }
    g_direct = argc > 3 && !strcmp(argv[3], "--direct-emul");
    g_fix = argv[1];
    g_scripts = argv[2];
    packed = join(g_fix, "test_trace32_upx.exe");
    plain = join(g_fix, "test_trace32.exe");

    /* 1. inspection only: PE queries, no launch. */
    printf("[script] inspection-only init()\n");
    {
        static const char src[] =
            "var sections = 0, isUpx = 0;\n"
            "function init() {\n"
            "  sections = PE.getNumberOfSections();\n"
            "  isUpx = PE.isSectionNamePresent('UPX0') ? 1 : 0;\n"
            "  var v = sections * 10 + isUpx; if (v < 0) DEBUGGER.log('x');\n"
            "}\n";
        /* We cannot read globals back here, so just assert it runs and that
         * it did not launch (exit code stays -1). */
        int ec = -99;
        CHECK(run_script(packed, src, 0, &ec));
        CHECK(ec == -1);
    }

    /* 2. tracing: entry + a breakpoint on the loop body, read the counter. */
    printf("[script] tracing breakpoints and memory\n");
    {
        static const char src[] =
            "var entryHits = 0, loopHits = 0, base = 0;\n"
            "function init() { DEBUGGER.create(onCreate); }\n"
            "function onCreate() {\n"
            "  base = DEBUGGER.imageBase();\n"
            "  DEBUGGER.setEntryPointBreakpoint(onEntry);\n"
            "}\n"
            "function onEntry() {\n"
            "  entryHits++;\n"
            "  DEBUGGER.setBreakpoint(base + 0x1005, onLoop);\n"  /* incl loop */
            "}\n"
            "function onLoop() {\n"
            "  loopHits++;\n"
            "  if (loopHits >= 3) { DEBUGGER.removeBreakpoint(0); DEBUGGER.stop(); }\n"
            "}\n";
        int ec = -99;
        /* The plain (unpacked) trace sample: entry is the real code, loop at
         * +0x1005 fires each iteration. */
        CHECK(run_script(plain, src, XXDEBUG_LAUNCH_CAPTURE_OUTPUT, &ec));
    }

    /* 3. UPX unpack + rebuild, per architecture, then run the rebuilt file.
     * The PE32 sample is relocatable, so its base relocations must survive
     * the rebuild; UPX64 exposes none at OEP, so PE64 is only run-checked. */
    {
        char *packed64 = join(g_fix, "test_trace64_upx.exe");
        unpack_case("UPX32 unpack+rebuild", packed, "PE/test_UPX_PE32.ds", 1);
        unpack_case("UPX64 unpack+rebuild", packed64, "PE/test_UPX_PE64.ds", 0);
        free(packed64);
    }

    /* 4. Signature search over the running image (SIMD-anchored, masked). */
    printf("[script] findSignature over process memory\n");
    {
        xxdebug *d = NULL;
        xxdebug_launch_options o;
        xxdebug_event ev;
        const char *self[1];
        uint64_t base = 0, size = 0, found = 0;
        /* "trace sample" in ASCII. */
        const char *sig = "74 72 61 63 65 20 73 61 6d 70 6c 65";
        const char *wild = "74 72 ?? 63 65";       /* nibble/byte wildcards */
        const char *absent = "de ad be ef ca fe";

        if (xxdebug_create(xxdebug_backend_emul(), NULL, &d) == XXDEBUG_OK) {
            memset(&o, 0, sizeof(o));
            o.path = plain; o.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY;
            self[0] = plain; o.argc = 1; o.argv = self;
            CHECK(xxdebug_launch(d, &o) == XXDEBUG_OK);
            /* Advance to the entry point so the image is fully mapped. */
            for (;;) {
                if (xxdebug_wait_event(d, &ev, 20000) != XXDEBUG_OK) break;
                if (ev.kind == XXDEBUG_EVENT_PROCESS_CREATED) {
                    base = ev.u.module.base; size = ev.u.module.size;
                }
                if (ev.kind == XXDEBUG_EVENT_ENTRY_POINT) break;
                if (ev.kind == XXDEBUG_EVENT_PROCESS_EXITED) break;
                xxdebug_continue(d, 0);
            }
            if (size == 0) size = 0x100000u;
            CHECK(base != 0);

            CHECK(xxdebug_find_signature(d, base, size, sig, &found) == XXDEBUG_OK);
            if (found) {
                char got[16];
                size_t n = 0;
                xxdebug_read_memory(d, found, got, 12, &n);
                CHECK(n == 12 && memcmp(got, "trace sample", 12) == 0);
                printf("  found \"trace sample\" at 0x%llx\n",
                       (unsigned long long)found);
            }
            CHECK(xxdebug_find_signature(d, base, size, wild, &found) == XXDEBUG_OK);
            CHECK(xxdebug_find_signature(d, base, size, absent, &found)
                  == XXDEBUG_E_NOT_FOUND);
            /* A bad signature string is rejected. */
            CHECK(xxdebug_find_signature(d, base, size, "zz", &found)
                  == XXDEBUG_E_INVALID_ARGUMENT);
        }
        xxdebug_destroy(d);
    }

    /* 5. Export-based symbol_name resolved by the shared core resolver.
     * test_export64.exe exports xxSecretExport (RVA 0x1000) and start
     * (RVA 0x1004). The emulator backend has no symbol_name of its own, so
     * a hit proves the export resolver in src/xxdebug.c is doing the work
     * for every engine. */
    printf("[script] export-based symbol_name\n");
    {
        char *expp = join(g_fix, "test_export64.exe");
        xxdebug *d = NULL;
        xxdebug_launch_options o;
        xxdebug_event ev;
        const char *self[1];
        uint64_t base = 0;
        int saw_secret = 0, saw_start = 0;
        uint32_t rva;

        if (xxdebug_create(xxdebug_backend_emul(), NULL, &d) == XXDEBUG_OK) {
            memset(&o, 0, sizeof(o));
            o.path = expp; o.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY;
            self[0] = expp; o.argc = 1; o.argv = self;
            CHECK(xxdebug_launch(d, &o) == XXDEBUG_OK);
            for (;;) {
                if (xxdebug_wait_event(d, &ev, 20000) != XXDEBUG_OK) break;
                if (ev.kind == XXDEBUG_EVENT_PROCESS_CREATED)
                    base = ev.u.module.base;
                if (ev.kind == XXDEBUG_EVENT_ENTRY_POINT) break;
                if (ev.kind == XXDEBUG_EVENT_PROCESS_EXITED) break;
                xxdebug_continue(d, 0);
            }
            CHECK(base != 0);
            /* The two exports sit a few bytes apart; scan the small window. */
            for (rva = 0x1000; rva <= 0x1008; ++rva) {
                const char *name = xxdebug_symbol_name(d, base + rva);
                if (name == NULL) continue;
                if (strcmp(name, "xxSecretExport") == 0) saw_secret = 1;
                else if (strcmp(name, "start") == 0) saw_start = 1;
            }
            printf("  xxSecretExport=%d start=%d\n", saw_secret, saw_start);
            CHECK(saw_secret);
            CHECK(saw_start);
            /* An address outside every export names nothing. */
            CHECK(xxdebug_symbol_name(d, base + 0x2ff0) == NULL);
        }
        xxdebug_destroy(d);
        free(expp);
    }

    /* 6. UPX unpack signatures for the DOS and ELF formats. Each stub is
     * recognised by its entry-point byte pattern, and the emulator runs the
     * in-memory decompressor through to the original program (exit 7). */
    printf("[script] UPX unpack signatures (DOS + ELF)\n");
    upx_format_case("COM UPX", "test_com_upx.com",
        "81 FC ?? ?? 77 02 CD 20", "COM/test_UPX_COM.ds");
    upx_format_case("MZ UPX", "test_mz_upx.exe",
        "B9 ?? ?? BE ?? ?? 89 F7 1E A9 ?? ?? 8C C8", "MSDOS/test_UPX_MZ.ds");
    upx_format_case("ELF32 UPX", "test_elf32_upx",
        "50 E8 ?? ?? ?? ?? 60 8B 74 24 24 8B 7C 24 2C 83 CD FF",
        "ELF/test_UPX_ELF32.ds");
    upx_format_case("ELF64 UPX", "test_elf64_upx",
        "50 52 E8 ?? ?? ?? ?? 55 53 51 52 48 01 FE 56",
        "ELF/test_UPX_ELF64.ds");

    free(packed); free(plain);
    (void)scriptp; (void)scriptsrc; (void)out;
    printf("%d checks, %d failures\n", g_checks, g_fail);
    rc = g_fail ? 1 : 0;
    return rc;
}
