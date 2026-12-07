/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* A validated import list must leave pointer-shaped resources/data alone.
 * Reuse the engine-independent PE fixture and its independent file reader;
 * real fresh loaders below exercise both adapters at PE32/high PE64 bases. */
#define main pe_rebuild_inherited_fixture_main
#include "test_pe_rebuild.c"
#undef main

static unsigned inconsistent_header_mode;
static unsigned metadata_roundtrip_calls;
static xxdebugscript_status inconsistent_read(void *context, uint64_t address, void *buffer,
                                             size_t length, size_t *done)
{
    memory_target *m = context;
    xxdebugscript_status status = read_memory(context, address, buffer, length, done);
    if (status == XXDEBUGSCRIPT_OK && *done == length && address == m->storage && length == m->image_size) {
        uint8_t *bytes = buffer;
        switch (inconsistent_header_mode) {
        case 1: put(bytes + 0x94, 2, 0xffffu); break;
        case 2: put(bytes + 0x3c, 4, 0xffffffffu); break;
        case 3: put(bytes + 0x98 + 56, 4, 0xffffffffu); break;
        case 4: put(bytes + 0x86, 2, 0xffffu); break;
        default: break;
        }
    }
    return status;
}

static xxdebugscript_status explicit_resolver(void *context, const char *module,
                                            const char *name, uint64_t *address)
{
    memory_target *m = context;
    if (metadata_roundtrip_calls && !strcmp(module, "kernel32.dll") && !strcmp(name, "GetTickCount")) {
        *address = UINT64_C(0x77001000) + (metadata_roundtrip_calls++ > 1u ? 4u : 0u);
        return XXDEBUGSCRIPT_OK;
    }
    xxdebugscript_status status = resolve_symbol(context, module, name, address);
    if (status == XXDEBUGSCRIPT_OK || m->resolver_mode) return status;
    if (!strcmp(module, "user32.dll") && !strcmp(name, "MessageBoxA")) {
        *address = UINT64_C(0x77001100);
        return XXDEBUGSCRIPT_OK;
    }
    if (!strcmp(module, "oleaut32.dll") && !strcmp(name, "#7")) {
        *address = UINT64_C(0x77001300);
        return XXDEBUGSCRIPT_OK;
    }
    /* A qualified source selector may forward to another exact owner. */
    if (!strcmp(module, "forward.dll") && !strcmp(name, "Tick")) {
        *address = UINT64_C(0x77001000);
        return XXDEBUGSCRIPT_OK;
    }
    return XXDEBUGSCRIPT_E_NOT_FOUND;
}

static void explicit_image(memory_target *m, unsigned width)
{
    uint8_t *resource;
    initialize_inventory(m, width, 2, 1, 0x10);
    put(m->image + 0x2100, width, UINT64_C(0x77001000));
    if (width == 8) {
        m->image[0x1400] = 0xff; m->image[0x1401] = 0x25;
        put(m->image + 0x1402, 4, 0xfa);
        put(m->image + 0x1500, 8, UINT64_C(0x77001000));
    } else {
        m->image[0x1400] = 0xe9;
        put(m->image + 0x1401, 4, UINT64_C(0x77001000) - (m->storage + 0x1405));
    }
    put(m->image + 0x2200, width, m->storage + 0x1400);
    /* An actual RT_RCDATA / 100 / 1033 resource holds a pointer-shaped
     * constant, a trampoline-shaped constant and an unrelated marker. */
    put(m->image + 0x98 + (width == 8 ? 112 : 96) + 16, 4, 0x3000);
    put(m->image + 0x98 + (width == 8 ? 112 : 96) + 20, 4, 0x120);
    resource = m->image + 0x3000;
    put(resource + 14, 2, 1); put(resource + 16, 4, 10); put(resource + 20, 4, 0x80000020);
    put(resource + 0x20 + 14, 2, 1); put(resource + 0x30, 4, 100); put(resource + 0x34, 4, 0x80000038);
    put(resource + 0x38 + 14, 2, 1); put(resource + 0x48, 4, 1033); put(resource + 0x4c, 4, 0x50);
    put(resource + 0x50, 4, 0x3100); put(resource + 0x54, 4, 0x20);
    put(resource + 0x100, width, UINT64_C(0x77001000));
    put(resource + 0x108, width, m->storage + 0x1400);
    put(resource + 0x118, 8, UINT64_C(0x1020304050607080));
}

static void fresh_explicit(memory_target *m, const char *path, int execute_tick)
{
#ifdef PE_REBUILD_NATIVE_REPLAY
    unsigned adapter;
    for (adapter = 0; adapter < 2; ++adapter) {
        xxdebug *debug = NULL;
        xxdebug_script *script = NULL;
        const char *error = NULL;
        char code[4000], instrumentation[700];
        int ok;
        if (!adapter) script = xxdebug_script_new_emul(NULL, path);
        else {
            CHECK(xxdebug_create(xxdebug_backend_emul(), NULL, &debug) == XXDEBUG_OK);
            if (debug) script = xxdebug_script_new(debug, path);
        }
        CHECK(script != NULL);
        if (!script) { xxdebug_destroy(debug); continue; }
        instrumentation[0] = 0;
        if (execute_tick) snprintf(instrumentation, sizeof(instrumentation),
            "var tick=DEBUGGER.%s(b+%u);DEBUGGER.setHardwareBreakpoint(tick,function(){apiHit=true;},1);"
            "DEBUGGER.setHardwareBreakpoint(b+%u,function(){callReturned=true;},1);",
            m->width == 8 ? "readU64" : "readU32", m->iat, m->width == 8 ? 0x100au : 0x1006u);
        snprintf(code, sizeof(code),
            "var hit=false,apiHit=false,callReturned=false;function init(){DEBUGGER.onExit(function(){if(!hit)throw 'no fresh entry';%s});"
            "DEBUGGER.create(function(){DEBUGGER.setEntryPointBreakpoint(function(){hit=true;var b=DEBUGGER.imageBase();"
            "if(DEBUGGER.ip()!=b+4096||DEBUGGER.pointerSize()!=%u)throw 'fresh entry';%s"
            "for(var r=0;r<%u;r++)for(var f=0;f<%u;f++){var q=r%%2?'user32.dll!MessageBoxA':'kernel32.dll!GetTickCount',"
            "v=DEBUGGER.%s(b+%u+r*%u+f*%u);if(DEBUGGER.symbolName(v,true)!=q||DEBUGGER.resolveApi(q)!=v)throw 'fresh selected import';}"
            "if(DEBUGGER.%s(b+8448)!=1996492800||DEBUGGER.%s(b+8704)!=%.0f||"
            "DEBUGGER.%s(b+12544)!=1996492800||DEBUGGER.%s(b+12552)!=%.0f||"
            "DEBUGGER.readU32(b+12568)!=1348497536||DEBUGGER.readU32(b+12572)!=270544960)throw 'unselected data or resource changed';"
            "});});}",
            execute_tick ? "if(!apiHit||!callReturned)throw 'selected original API did not execute and return';" : "",
            m->width, instrumentation,
            m->inventory_runs, m->inventory_each, m->width == 8 ? "readU64" : "readU32",
            m->iat, m->inventory_each * m->width + m->inventory_gap, m->width,
            m->width == 8 ? "readU64" : "readU32", m->width == 8 ? "readU64" : "readU32", (double)(m->storage + 0x1400),
            m->width == 8 ? "readU64" : "readU32", m->width == 8 ? "readU64" : "readU32", (double)(m->storage + 0x1400));
        ok = xxdebug_script_run(script, code, strlen(code), "fresh-explicit-imports", &error);
        if (!ok) fprintf(stderr, "fresh explicit %u-bit adapter%u: %s\n", m->width * 8, adapter, error ? error : "none");
        CHECK(ok); CHECK(xxdebug_script_exit_code(script) == 0);
        xxdebug_script_free(script); xxdebug_destroy(debug);
    }
#else
    (void)m; (void)path; (void)execute_tick;
#endif
}

static void verify_explicit(memory_target *m, const char *path)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *bytes;
    size_t size, dir, descriptor, position;
    unsigned r, f;
    CHECK(file != NULL); if (!file) return;
    CHECK(fseek(file, 0, SEEK_END) == 0); length = ftell(file); rewind(file);
    CHECK(length > 0); if (length <= 0) { fclose(file); return; }
    size = (size_t)length; bytes = malloc(size); CHECK(bytes != NULL);
    if (!bytes) { fclose(file); return; }
    CHECK(fread(bytes, 1, size, file) == size); fclose(file);
    dir = (size_t)get(bytes + 0x3c, 4) + 24 + (m->width == 8 ? 112u : 96u);
    CHECK(get(bytes + dir + 12, 4) == (m->inventory_runs + 1u) * 20u);
    descriptor = rva_offset(bytes, size, (uint32_t)get(bytes + dir + 8, 4));
    CHECK(descriptor != SIZE_MAX);
    if (descriptor != SIZE_MAX) {
        for (r = 0; r < m->inventory_runs; ++r) {
            size_t d = descriptor + r * 20u, ilt;
            const char *name;
            CHECK(d + 20u <= size); if (d + 20u > size) break;
            name = text_at(bytes, size, (uint32_t)get(bytes + d + 12, 4));
            CHECK(name && !strcmp(name, r % 2 ? "user32.dll" : "kernel32.dll"));
            CHECK(get(bytes + d + 16, 4) == m->iat + r * (m->inventory_each*m->width + m->inventory_gap));
            ilt = rva_offset(bytes, size, (uint32_t)get(bytes + d, 4));
            CHECK(ilt != SIZE_MAX); if (ilt == SIZE_MAX) continue;
            for (f = 0; f < m->inventory_each; ++f) {
                name = text_at(bytes, size, (uint32_t)get(bytes + ilt + f*m->width, m->width) + 2u);
                CHECK(name && !strcmp(name, r % 2 ? "MessageBoxA" : "GetTickCount"));
            }
            CHECK(get(bytes + ilt + m->inventory_each*m->width, m->width) == 0u);
        }
        CHECK(descriptor + (m->inventory_runs + 1u)*20u <= size);
        if (descriptor + (m->inventory_runs + 1u)*20u <= size)
            for (f = 0; f < 20u; ++f) CHECK(bytes[descriptor + m->inventory_runs*20u + f] == 0u);
    }
    /* Every reached body byte survives, including selected wrapper pointers,
     * unselected API-like constants, the resource tree and its payload. */
    for (position = 0x1000; position < m->image_size; ++position) {
        size_t at = rva_offset(bytes, size, (uint32_t)position);
        CHECK(at != SIZE_MAX && bytes[at] == m->image[position]);
    }
    free(bytes);
}

static void explicit_case(memory_target *m, const char *label, const char *setup,
                          int expected, int positive_kind)
{
    xxdebugscript_target_ops ops = operations;
    xxdebugscript_target target = {&ops, m};
    xxdebug_script *script;
    const char *error = NULL;
    char source[6000], path[160];
    uint8_t before[sizeof(m->image)];
    FILE *file;
    int ok;
    ops.resolve_symbol = m->resolver_missing ? NULL : explicit_resolver;
    ops.read_memory = inconsistent_read;
    snprintf(path, sizeof(path), "explicit-%u-%s.exe", m->width * 8, label);
    remove(path);
    snprintf(source, sizeof(source), "function init(){DEBUGGER.create(function(){DEBUGGER.setEntryPointBreakpoint(function(){%s;"
        "var d=DEBUGGER.dumpAndRebuildAsPE();if(!d.save('%s'))throw 'save';DEBUGGER.stop();});});}", setup, path);
    memcpy(before, m->image, sizeof(before));
    script = xxdebug_script_new_target(&target, "stopped-explicit-import-target");
    CHECK(script != NULL); if (!script) return;
    ok = xxdebug_script_run(script, source, strlen(source), label, &error);
    if (ok != expected) fprintf(stderr, "explicit %u-bit %s: success=%d error=%s\n", m->width * 8, label, ok, error ? error : "none");
    CHECK(ok == expected); CHECK(!memcmp(before, m->image, sizeof(before)));
    file = fopen(path, "rb"); CHECK((file != NULL) == expected);
    if (file) fclose(file);
    if (expected && (positive_kind == 1 || positive_kind == 6)) {
        verify_explicit(m, path);
        fresh_explicit(m, path, positive_kind == 6);
    } else if (expected && positive_kind == 4) {
        verify_explicit(m, path);
        fresh_inventory(m, path);
    } else if (expected && (positive_kind == 3 || positive_kind == 5)) {
        long length; uint8_t *bytes; size_t size, dir, d, ilt; const char *text;
        file = fopen(path, "rb"); CHECK(file != NULL);
        if (file) {
            CHECK(fseek(file, 0, SEEK_END) == 0); length = ftell(file); rewind(file);
            CHECK(length > 0); size = length > 0 ? (size_t)length : 0; bytes = malloc(size);
            CHECK(bytes != NULL);
            if (bytes) {
                CHECK(fread(bytes, 1, size, file) == size);
                dir = 0x98 + (m->width == 8 ? 112u : 96u);
                CHECK(get(bytes + dir + 12, 4) == 40u);
                d = rva_offset(bytes, size, (uint32_t)get(bytes + dir + 8, 4)); CHECK(d != SIZE_MAX);
                if (d != SIZE_MAX) {
                    text = text_at(bytes, size, (uint32_t)get(bytes + d + 12, 4));
                    CHECK(text && !strcmp(text, positive_kind == 3 ? "forward.dll" : "oleaut32.dll"));
                    CHECK(get(bytes + d + 16, 4) == m->iat);
                    ilt = rva_offset(bytes, size, (uint32_t)get(bytes + d, 4)); CHECK(ilt != SIZE_MAX);
                    if (ilt != SIZE_MAX) {
                        if (positive_kind == 3) {
                            text = text_at(bytes, size, (uint32_t)get(bytes + ilt, m->width) + 2u);
                            CHECK(text && !strcmp(text, "Tick"));
                        } else CHECK(get(bytes + ilt, m->width) == (m->width == 8 ? UINT64_C(0x8000000000000007) : UINT64_C(0x80000007)));
                        CHECK(get(bytes + ilt + m->width, m->width) == 0u);
                    }
                }
                free(bytes);
            }
            fclose(file);
        }
    } else if (expected && positive_kind == 2) {
        unsigned char bytes[0x200]; size_t n;
        file = fopen(path, "rb"); CHECK(file != NULL);
        if (file) {
            n = fread(bytes, 1, sizeof(bytes), file); fclose(file); CHECK(n == sizeof(bytes));
            CHECK(get(bytes + 0x98 + (m->width == 8 ? 112 : 96) + 8, 4) == 0);
            CHECK(get(bytes + 0x98 + (m->width == 8 ? 112 : 96) + 12, 4) == 0);
        }
    }
    CHECK(m->terminated == 1); xxdebug_script_free(script); CHECK(m->destroyed == 1); remove(path);
}

static void metadata_setup(const char *input, char *output, size_t capacity)
{
    const char *old = "DEBUGGER.addImport(", *replacement = "DEBUGGER.addImportFromMetadata(";
    size_t used = 0, old_length = strlen(old), replacement_length = strlen(replacement);
    while (*input) {
        size_t n = !strncmp(input, old, old_length) ? replacement_length : 1u;
        const char *part = n == replacement_length ? replacement : input;
        CHECK(used + n < capacity);
        if (used + n >= capacity) { output[0] = 0; return; }
        memcpy(output + used, part, n); used += n;
        input += n == replacement_length ? old_length : 1u;
    }
    output[used] = 0;
}

static void explicit_cases(unsigned width)
{
    memory_target m; char setup[900]; unsigned i;
    const char *bad[] = {
        "DEBUGGER.addImport(6144,'kernel32.dll','GetTickCount')",
        "DEBUGGER.setImportsComplete()",
        "DEBUGGER.clearImports()",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.setImportsComplete();DEBUGGER.addImport(6144,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','GetTickCount');DEBUGGER.addImport(6144,'user32.dll','MessageBoxA')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(1.5,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(-1,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(4294967296,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(NaN,'kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport('6144','kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'../kernel32.dll','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll!x','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','x!y')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','#65536')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','#-1')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','#')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll',null)",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll\\x00x','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','GetTickCount\\x00x')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','GetTickCount')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'kernel32.dll','NoSuchExport');DEBUGGER.setImportsComplete()",
        "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'wrong.dll','GetTickCount');DEBUGGER.setImportsComplete()",
        "DEBUGGER.clearImports();DEBUGGER.addImport(64,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()",
        "DEBUGGER.clearImports();DEBUGGER.addImport(20479,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()",
        "DEBUGGER.clearImports();for(var i=0;i<1025;i++)DEBUGGER.addImport(16384+i*8,'kernel32.dll','GetTickCount')",
    };
    explicit_image(&m, width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'USER32.DLL','MessageBoxA');"
        "DEBUGGER.addImport(%u,'KERNEL32.DLL','GetTickCount');if(DEBUGGER.setImportsComplete()!=2)throw 'count'",
        m.iat + width + 0x10, m.iat);
    explicit_case(&m, "resource-and-data-unselected", setup, 1, 1);
    explicit_image(&m, width); m.scratch_symbol = 1;
    explicit_case(&m, "borrowed-symbol-lifetime", setup, 1, 1);
    explicit_image(&m, width);
    put(m.image + m.iat, width, m.storage + 0x1400);
    explicit_case(&m, "bounded-jump-wrapper", setup, 1, 1);
    explicit_image(&m, width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'USER32.DLL','MessageBoxA');"
        "try{DEBUGGER.addImport(%u,'wrong.dll','x');throw 'duplicate accepted';}catch(e){};"
        "DEBUGGER.addImport(%u,'KERNEL32.DLL','GetTickCount');if(DEBUGGER.setImportsComplete()!=2)throw 'count';"
        "if(DEBUGGER.setImportsComplete()!=2)throw 'repeat count'", m.iat + width + 0x10, m.iat + width + 0x10, m.iat);
    explicit_case(&m, "caught-rejection-preserves-valid-collection", setup, 1, 1);
    explicit_image(&m, width);
    explicit_case(&m, "empty-complete-clears-old-directory", "DEBUGGER.clearImports();DEBUGGER.setImportsComplete()", 1, 2);
    explicit_image(&m, width);
    explicit_case(&m, "collection-restart", "DEBUGGER.clearImports();DEBUGGER.addImport(6144,'wrong.dll','x');DEBUGGER.clearImports();DEBUGGER.setImportsComplete()", 1, 2);
    explicit_image(&m, width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'forward.dll','Tick');DEBUGGER.setImportsComplete()", m.iat);
    explicit_case(&m, "forwarded-source-selector-retained", setup, 1, 3);
    explicit_image(&m, width); put(m.image + m.iat, width, UINT64_C(0x77001300));
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'oleaut32.dll','#00007');DEBUGGER.setImportsComplete()", m.iat);
    explicit_case(&m, "ordinal-selector-preserved", setup, 1, 5);
    initialize_inventory(&m, width, 1, 1024, 0);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();for(var i=0;i<1024;i++)DEBUGGER.addImport(%u+i*%u,'kernel32.dll','GetTickCount');"
        "if(DEBUGGER.setImportsComplete()!=1024)throw 'capacity'", m.iat, width);
    explicit_case(&m, "exact-1024-capacity", setup, 1, 4);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'USER32.DLL','MessageBoxA');"
        "DEBUGGER.addImport(%u,'KERNEL32.DLL','GetTickCount');DEBUGGER.setImportsComplete()",
        m.iat + width + 0x10, m.iat);
    for (i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
        char label[40], metadata[1300]; snprintf(label, sizeof(label), "invalid-%u", i);
        explicit_image(&m, width); explicit_case(&m, label, bad[i], 0, 0);
        snprintf(label, sizeof(label), "metadata-invalid-%u", i);
        metadata_setup(bad[i], metadata, sizeof(metadata));
        explicit_image(&m, width); explicit_case(&m, label, metadata, 0, 0);
    }
    explicit_image(&m, width); m.resolver_missing = 1;
    explicit_case(&m, "missing-resolver", setup, 0, 0);
    explicit_image(&m, width); m.bare_terminal = 1;
    explicit_case(&m, "unqualified-terminal", setup, 0, 0);
    explicit_image(&m, width); m.resolver_mode = 2;
    explicit_case(&m, "roundtrip-mismatch", setup, 0, 0);
    explicit_image(&m, width);
    {
        uint8_t *section = m.image + 0x98 + (width == 8 ? 0xf0u : 0xe0u);
        put(m.image + 0x86, 2, 2);
        memcpy(section + 40u, section, 40u);
        put(section + 40u + 12u, 4, m.iat + width / 2u);
        put(section + 40u + 8u, 4, width);
        put(section + 40u + 16u, 4, width);
        snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat);
        explicit_case(&m, "partial-second-section-overlap", setup, 0, 0);
    }
    explicit_image(&m, width);
    {
        uint8_t *section = m.image + 0x98 + (width == 8 ? 0xf0u : 0xe0u);
        put(m.image + 0x86, 2, 2);
        memcpy(section + 40u, section, 40u);
        put(section + 40u + 12u, 4, m.iat - 0x1fcu);
        put(section + 40u + 8u, 4, 0x1f8u);
        put(section + 40u + 16u, 4, 0u);
        snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat);
        explicit_case(&m, "new-raw-padding-overlaps-selected-slot", setup, 0, 0);
    }
    for (i = 1; i <= 4; ++i) {
        char label[48]; snprintf(label, sizeof(label), "inconsistent-header-snapshot-%u", i);
        explicit_image(&m, width);
        snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat);
        inconsistent_header_mode = i;
        explicit_case(&m, label, setup, 0, 0);
        inconsistent_header_mode = 0;
    }
    if (width == 8) {
        explicit_image(&m, width);
        snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');"
            "DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat, m.iat + 4);
        explicit_case(&m, "overlapping-wide-slots", setup, 0, 0);
    }
}

/* The reached program cannot call its zero/redirected IAT. The metadata-only
 * path serializes exactly those reached bytes and a separate INT. A real fresh
 * loader binds the original selector; the guest then CALLs that API and exits. */
static void metadata_payload(memory_target *m)
{
    uint8_t *p = m->image + 0x1000;
    if (m->width == 8) {
        memcpy(p, "\x48\x83\xec\x28\xff\x15", 6);
        put(p + 6, 4, m->iat - 0x100a);
        memcpy(p + 10, "\x48\x83\xc4\x28\x31\xc0\xc3", 7);
    } else {
        p[0] = 0xff; p[1] = 0x15; put(p + 2, 4, m->preferred + m->iat);
        memcpy(p + 6, "\x31\xc0\xc3", 3);
    }
}

static void metadata_cases(unsigned width)
{
    memory_target m; char setup[1000], strict[1000]; unsigned i;
    explicit_image(&m, width);
    snprintf(strict, sizeof(strict), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');"
        "DEBUGGER.addImport(%u,'user32.dll','MessageBoxA');DEBUGGER.setImportsComplete()", m.iat, m.iat + width + 0x10);
    metadata_setup(strict, setup, sizeof(setup));
    explicit_image(&m, width); metadata_payload(&m);
    put(m.image + m.iat, width, 0); put(m.image + m.iat + width + 0x10, width, 0);
    explicit_case(&m, "strict-still-rejects-unbound-slots", strict, 0, 0);
    explicit_image(&m, width); metadata_payload(&m);
    put(m.image + m.iat, width, 0); put(m.image + m.iat + width + 0x10, width, 0);
    explicit_case(&m, "metadata-unbound-fresh-original-API-executes", setup, 1, 6);
    explicit_image(&m, width); metadata_payload(&m);
    put(m.image + m.iat, width, m.storage + 0x1600);
    memcpy(m.image + 0x1600, "\x55\x8b\xec\x31\xc0\xc9\xc3", 7);
    put(m.image + m.iat + width + 0x10, width, width == 8 ? UINT64_C(0x1122334455667788) : UINT32_C(0x77999999));
    explicit_case(&m, "strict-still-rejects-custom-function", strict, 0, 0);
    explicit_image(&m, width); metadata_payload(&m);
    put(m.image + m.iat, width, m.storage + 0x1600);
    memcpy(m.image + 0x1600, "\x55\x8b\xec\x31\xc0\xc9\xc3", 7);
    put(m.image + m.iat + width + 0x10, width, width == 8 ? UINT64_C(0x1122334455667788) : UINT32_C(0x77999999));
    explicit_case(&m, "metadata-redirected-fresh-original-API-executes", setup, 1, 6);
    explicit_image(&m, width); metadata_payload(&m); m.scratch_symbol = 1;
    put(m.image + m.iat, width, 0);
    explicit_case(&m, "metadata-borrowed-canonical-name-lifetime", setup, 1, 6);
    explicit_image(&m, width); metadata_payload(&m); put(m.image + m.iat, width, 0);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');"
        "DEBUGGER.addImport(%u,'user32.dll','MessageBoxA');DEBUGGER.setImportsComplete()", m.iat, m.iat + width + 0x10);
    explicit_case(&m, "metadata-and-strict-entries-mixed", setup, 1, 6);
    explicit_image(&m, width); put(m.image + m.iat, width, 0);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');"
        "DEBUGGER.addImportFromMetadata(%u,'user32.dll','MessageBoxA');DEBUGGER.setImportsComplete()", m.iat, m.iat + width + 0x10);
    explicit_case(&m, "metadata-does-not-relax-another-strict-entry", setup, 0, 0);
    explicit_image(&m, width); put(m.image + m.iat, width, 0);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'forward.dll','Tick');DEBUGGER.setImportsComplete()", m.iat);
    explicit_case(&m, "metadata-forwarded-source-selector-retained", setup, 1, 3);
    explicit_image(&m, width); put(m.image + m.iat, width, 0);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'oleaut32.dll','#00007');DEBUGGER.setImportsComplete()", m.iat);
    explicit_case(&m, "metadata-original-ordinal-selector-retained", setup, 1, 5);
    initialize_inventory(&m, width, 1, 1024, 0); memset(m.image + m.iat, 0, 1024u * width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();for(var i=0;i<1024;i++)DEBUGGER.addImportFromMetadata(%u+i*%u,'kernel32.dll','GetTickCount');"
        "if(DEBUGGER.setImportsComplete()!=1024)throw 'metadata capacity'", m.iat, width);
    explicit_case(&m, "metadata-exact-1024-capacity", setup, 1, 4);
    explicit_image(&m, width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat);
    for (i = 0; i < 4; ++i) {
        char label[80]; explicit_image(&m, width); put(m.image + m.iat, width, 0);
        if (i == 0) m.resolver_missing = 1;
        if (i == 1) m.bare_terminal = 1;
        if (i == 2) m.unbound = 1; /* requested export has no canonical identity */
        if (i == 3) metadata_roundtrip_calls = 1;
        snprintf(label, sizeof(label), "metadata-invalid-canonical-identity-%u", i);
        explicit_case(&m, label, setup, 0, 0); metadata_roundtrip_calls = 0;
    }
    for (i = 0; i < 7; ++i) {
        uint8_t *section; char label[80];
        if (i == 2 && width == 4) continue;
        explicit_image(&m, width); section = m.image + 0x98 + (width == 8 ? 0xf0u : 0xe0u);
        if (i < 2) {
            put(m.image + 0x86, 2, 2); memcpy(section + 40u, section, 40u);
            put(section + 40u + 12u, 4, i ? m.iat - 0x1fcu : m.iat + width / 2u);
            put(section + 40u + 8u, 4, i ? 0x1f8u : width);
            put(section + 40u + 16u, 4, i ? 0u : width);
        } else if (i > 2) inconsistent_header_mode = i - 2u;
        if (i == 2) snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');"
            "DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat, m.iat + 4u);
        else snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat);
        snprintf(label, sizeof(label), "metadata-layout-header-bounds-%u", i);
        explicit_case(&m, label, setup, 0, 0); inconsistent_header_mode = 0;
    }
    explicit_image(&m, width);
    snprintf(setup, sizeof(setup), "DEBUGGER.clearImports();DEBUGGER.addImportFromMetadata(%u,'kernel32.dll','GetTickCount');"
        "DEBUGGER.addImport(%u,'kernel32.dll','GetTickCount');DEBUGGER.setImportsComplete()", m.iat, m.iat);
    explicit_case(&m, "metadata-strict-cross-method-duplicate", setup, 0, 0);
}

int main(void)
{
    explicit_cases(4); explicit_cases(8);
    metadata_cases(4); metadata_cases(8);
    printf("Explicit PE imports: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
