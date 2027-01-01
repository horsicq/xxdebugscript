/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/*
 * xxdebugscript.c - the DEBUGGER / DUMPER / DUMPER_PE script classes and the
 * init() driver. See xxdebugscript.h.
 *
 * Built on xxfclib's embedded JavaScript interpreter (xx_js), the same one
 * die_engine uses for signature scripts. The file under debug is bound as a
 * small PE / Binary object; execution uses the common target interface.
 */
#include "xxdebugscript/xxdebugscript.h"
#include "xxdebugscript_dotnet.h"
#include "xxdebugscript_resources.h"
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
#include "xxdebugscript_telemetry.h"
#include <inttypes.h>
#endif

#include <xxfclib/js/xx_js.h>
#include <xxfclib/data/xx_data.h>
#include <xxfclib/rt/xx_rt.h>
#include <xxfclib/algo/lzma/xx_lzma.h>
#include <xxfclib/algo/lzmat/xx_lzmat.h>
#include <xxfclib/algo/aplib/xx_aplib.h>
#include <xxfclib/algo/andpakk_cm/xx_andpakk_cm.h>
#include <xxfclib/algo/deflate/xx_deflate.h>
#include <xxfclib/algo/lzip/xx_lzip.h>
#include <xxfclib/algo/aes/xx_aes.h>
#include <xxfclib/algo/crc/xx_crc.h>
#include <xxfclib/algo/md5/xx_md5.h>
#include <xxfclib/formats/archive/gz/xx_gz.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_edit.h>
#include <xxfclib/formats/executable/pe/xx_pe_make.h>
#include <xxfclib/io/xx_io.h>

#include <stdint.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* MSVC reserves "cdecl" as a keyword (even in C17 mode), so the hookApi
 * calling-convention flag is named is_cdecl below. */

/* ------------------------------------------------------------ PE view  */

/* Just enough of a PE to answer a debugger script's questions, parsed from
 * the file on disk. Non-PE files leave section_count 0. */
typedef struct {
    char name[9];
    uint32_t va;
    uint32_t vsize;
    uint32_t raw;
    uint32_t rawsize;
} PeSection;

typedef struct {
    int is_pe;
    int is64;
    uint64_t image_base;
    uint32_t entry_rva;
    uint32_t nt_offset;
    uint16_t opt_magic;
    uint16_t machine;
    uint16_t section_count;
    uint32_t size_of_headers;
    uint32_t section_alignment;
    uint32_t file_alignment;
    PeSection sections[96];
} PeView;

/* ------------------------------------------------------------ state  */

typedef struct {
    uint8_t *data;
    size_t size;
    int is_pe;
    uint64_t base;
} DumpEntry;

typedef struct {
    uint32_t id; /* target breakpoint id */
    uint64_t address;
    JSVal cb;  /* owned */
    int shots; /* 0 = unlimited */
    int used;
    char *api_name; /* owned, API hook only */
    unsigned api_argc;
    int api_hook;
    int api_cdecl;
} BpEntry;

typedef struct {
    unsigned width;
    unsigned register_count;
    unsigned return_gpr;
    unsigned stack_arg_offset;
    int return_on_stack;
    int selectable_convention;
    int callee_pops_args;
    uint8_t argument_gprs[8];
} ApiHookAbi;

typedef struct {
    uint32_t rva;
    uint16_t type;
} RelocEntry;

#define REB_DEFAULT_IMPORT_SLOTS 65536u
#define REB_MAX_IMPORT_SLOTS 131072u
#define REB_DEFAULT_IMPORT_MODULES 4096u
#define REB_MAX_IMPORT_MODULES 16384u
#define REB_DEFAULT_IMPORT_THUNK_HOPS 32u
#define REB_MAX_IMPORT_THUNK_HOPS 64u
typedef enum {
    IMPORT_LIVE_EXPORT = 0,
    IMPORT_ORIGINAL_METADATA = 1
} ImportValidation;
typedef struct {
    uint32_t rva;
    char module[48];
    char name[128];
    ImportValidation validation;
} ImportEntry;

typedef struct {
    char *name;
    JSVal value;
} ScriptOption;

typedef struct {
    ScriptOption *items;
    size_t count, capacity;
} OptionList;

struct xxdebug_script {
    xxdebug_script_decode_fn decoder;
    void *decoder_context;
    xxdebugscript_target target;
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    xxds_telemetry *telemetry; /* owned by the direct adapter */
#endif
    int owns_target;
    JSCtx *js;
    xxdebugscript_dotnet *dotnet;

    uint8_t *file; /* target bytes on disk */
    size_t file_size;
    PeView pe;

    /* launch */
    xxdebugscript_format format;
    xxdebugscript_launch_flags flags;
    int argc;
    const char *const *argv;
    const char *workdir;
    char *target_path;
    uint64_t requested_base;

    /* session */
    JSVal create_cb;
    JSVal step_cb;
    JSVal input_cb;
    JSVal exit_cb;
    JSVal output_cb;
    int wants_debug;

    uint64_t image_base; /* from PROCESS_CREATED */
    uint64_t entry_addr;
    xxdebugscript_mode mode;

    BpEntry *bps;
    int bp_count, bp_cap;

    DumpEntry *dumps;
    int dump_count, dump_cap;

    RelocEntry *relocations;
    size_t relocation_count, relocation_capacity;
    int explicit_relocations, relocations_complete;

    ImportEntry *imports;
    size_t import_count, import_capacity;
    int explicit_imports, imports_complete;

    int pending_resume; /* 0 continue, 1 step, 2 stop */
    int stop;
    int stopped_by_script;
    int detach_on_success;
    int detached;
    int exited;
    int exit_code;

    char *error;
    OptionList defaults, overrides;
    int launched; /* the target exists: launch settings are final */
    int running;

    /* xxdebug_script_set_poll: the caller's callback, and whether it cancelled. */
    xxdebug_script_poll_fn poll;
    void *poll_context;
    int cancelled;
};

/* ------------------------------------------------------------ util  */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}
static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static uint64_t arg_u64(JSCtx *c, int argc, JSVal *argv, int i)
{
    double value;
    if (i >= argc) return 0;
    value = js_to_number(c, argv[i]);
    /* Floating-to-integer conversion is undefined outside the destination
     * range. Keep the existing modulo behavior for negative signed values,
     * but accept the full non-negative uint64 range and saturate overflow. */
    if (isnan(value)) return 0;
    if (value >= 18446744073709551616.0) return UINT64_MAX; /* 2^64 */
    if (value <= -9223372036854775808.0) return (uint64_t)INT64_MIN;
    if (value < 0) return (uint64_t)(int64_t)value;
    return (uint64_t)value;
}
static int arg_int(JSCtx *c, int argc, JSVal *argv, int i, int def)
{
    if (i >= argc || js_is_undefined(argv[i])) return def;
    return (int)js_to_int64(c, argv[i]);
}

static void set_error(xxdebug_script *s, const char *msg)
{
    free(s->error);
    s->error = msg ? strdup(msg) : NULL;
}

/* Options are data, never evaluated as JavaScript. Keep defaults and caller
 * overrides separate so replacement/clearing and repeated runs are predictable. */
static void options_free(xxdebug_script *s, OptionList *list)
{
    size_t i;
    for (i = 0; i < list->count; ++i) {
        free(list->items[i].name);
        js_release(s->js, list->items[i].value);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

static const ScriptOption *option_find(const OptionList *list, const char *name)
{
    size_t i;
    for (i = 0; i < list->count; ++i)
        if (!strcmp(list->items[i].name, name)) return &list->items[i];
    return NULL;
}

static JSVal option_get(xxdebug_script *s, const char *name)
{
    const ScriptOption *option = option_find(&s->overrides, name);
    if (!option) option = option_find(&s->defaults, name);
    return option ? js_dup(option->value) : js_undefined();
}

static int option_boolean(xxdebug_script *s, const char *name, int fallback, int *out)
{
    JSVal value = option_get(s, name);
    int valid = js_is_undefined(value) || value.tag == JT_BOOL;
    if (valid) *out = js_is_undefined(value) ? fallback : value.u.b;
    else js_throw(s->js, "option %s must be a boolean", name);
    js_release(s->js, value);
    return valid;
}

static int option_integer(xxdebug_script *s, const char *name, int64_t fallback, int64_t minimum, int64_t maximum, int64_t *out)
{
    JSVal value = option_get(s, name);
    double number = 0.0;
    int valid = js_is_undefined(value) || value.tag == JT_NUM;
    if (valid && !js_is_undefined(value)) {
        number = js_to_number(s->js, value);
        valid = isfinite(number) && floor(number) == number && number >= (double)minimum && number <= (double)maximum;
    }
    if (valid) *out = js_is_undefined(value) ? fallback : (int64_t)number;
    else js_throw(s->js, "option %s must be an integer from %lld to %lld", name, (long long)minimum, (long long)maximum);
    js_release(s->js, value);
    return valid;
}

static int option_key_start(char ch)
{
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_';
}

static int option_key_char(char ch)
{
    return option_key_start(ch) || (ch >= '0' && ch <= '9');
}

static int option_put(xxdebug_script *s, OptionList *list, char *name, JSVal value)
{
    size_t i;
    for (i = 0; i < list->count; ++i) {
        if (!strcmp(list->items[i].name, name)) {
            free(name);
            js_release(s->js, list->items[i].value);
            list->items[i].value = value;
            return 1;
        }
    }
    if (list->count == 1024) return 0;
    if (list->count == list->capacity) {
        size_t capacity = list->capacity ? list->capacity * 2 : 16;
        ScriptOption *items = (ScriptOption *)realloc(list->items, capacity * sizeof(*items));
        if (!items) return 0;
        list->items = items;
        list->capacity = capacity;
    }
    list->items[list->count].name = name;
    list->items[list->count++].value = value;
    return 1;
}

static int option_number(const char *text, double *number)
{
    const char *p = text;
    const char *end;
    int sign = 1;
    if (*p == '+' || *p == '-') {
        if (*p == '-') sign = -1;
        ++p;
    }
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        uint64_t value = 0;
        unsigned digit, count = 0;
        p += 2;
        while (*p) {
            if (*p >= '0' && *p <= '9') digit = (unsigned)(*p - '0');
            else if (*p >= 'a' && *p <= 'f') digit = (unsigned)(*p - 'a' + 10);
            else if (*p >= 'A' && *p <= 'F') digit = (unsigned)(*p - 'A' + 10);
            else return 0;
            if (value > (UINT64_C(9007199254740991) - digit) / 16) return 0;
            value = value * 16 + digit;
            ++p;
            ++count;
        }
        if (!count) return 0;
        *number = sign * (double)value;
        return 1;
    }
    /* Validate the grammar, then use the interpreter's locale-independent
     * decimal conversion instead of changing the host's numeric locale. */
    {
        unsigned digits = 0;
        while (*p >= '0' && *p <= '9') {
            ++p;
            ++digits;
        }
        if (*p == '.') {
            ++p;
            while (*p >= '0' && *p <= '9') {
                ++p;
                ++digits;
            }
        }
        if (!digits) return 0;
        if (*p == 'e' || *p == 'E') {
            unsigned exponent_digits = 0;
            ++p;
            if (*p == '+' || *p == '-') ++p;
            while (*p >= '0' && *p <= '9') {
                ++p;
                ++exponent_digits;
            }
            if (!exponent_digits) return 0;
        }
        if (*p) return 0;
    }
    *number = xx_rt_strtod(text, &end);
    if (*end || !isfinite(*number) || fabs(*number) > 9007199254740991.0) return 0;
    if (*number == 0) {
        for (p = text; *p && *p != 'e' && *p != 'E'; ++p)
            if (*p >= '1' && *p <= '9') return 0; /* underflow */
    }
    return 1;
}

static int options_parse(xxdebug_script *s, const char *text, OptionList *result)
{
    const char *p = text ? text : "", *origin = p;
    char *name = NULL, *value = NULL;
    JSVal parsed = js_undefined();
    const char *failure = "invalid option assignment";
    size_t length = strlen(p);
    if (length > 1048576) {
        set_error(s, "script options exceed 1 MiB");
        return 0;
    }
    while (*p) {
        const char *start;
        size_t count;
        while (isspace((unsigned char)*p) || *p == ';') ++p;
        if (!*p) break;
        start = p;
        if (!option_key_start(*p)) {
            failure = "expected an option name";
            goto failed;
        }
        while (option_key_char(*p)) ++p;
        count = (size_t)(p - start);
        name = (char *)malloc(count + 1);
        if (!name) {
            failure = "out of memory";
            goto failed;
        }
        memcpy(name, start, count);
        name[count] = 0;
        while (isspace((unsigned char)*p)) ++p;
        if (*p != '=') {
            failure = "expected '=' after the option name";
            goto failed;
        }
        ++p;
        while (isspace((unsigned char)*p)) ++p;
        if (*p == '\'' || *p == '"') {
            char quote = *p++;
            size_t used = 0;
            value = (char *)malloc(strlen(p) + 1);
            if (!value) {
                failure = "out of memory";
                goto failed;
            }
            while (*p && *p != quote) {
                char ch = *p++;
                if (ch == '\\') {
                    ch = *p++;
                    if (ch == 'n') ch = '\n';
                    else if (ch == 'r') ch = '\r';
                    else if (ch == 't') ch = '\t';
                    else if (ch != '\\' && ch != '\'' && ch != '"') {
                        failure = "invalid quoted option escape";
                        goto failed;
                    }
                }
                value[used++] = ch;
            }
            if (*p != quote) {
                failure = "unterminated quoted option value";
                goto failed;
            }
            ++p;
            value[used] = 0;
            while (isspace((unsigned char)*p)) ++p;
            if (*p && *p != ';') {
                failure = "unexpected text after quoted option value";
                goto failed;
            }
            parsed = js_strn(s->js, value, used);
        } else {
            double number;
            int numeric;
            start = p;
            while (*p && *p != ';') ++p;
            count = (size_t)(p - start);
            while (count && isspace((unsigned char)start[count - 1])) --count;
            value = (char *)malloc(count + 1);
            if (!value) {
                failure = "out of memory";
                goto failed;
            }
            memcpy(value, start, count);
            value[count] = 0;
            numeric = (value[0] >= '0' && value[0] <= '9') || (value[0] == '.' && value[1] >= '0' && value[1] <= '9') ||
                      ((value[0] == '+' || value[0] == '-') && ((value[1] >= '0' && value[1] <= '9') || value[1] == '.')) || !strcmp(value, "NaN") ||
                      !strcmp(value, "Infinity") || !strcmp(value, "+Infinity") || !strcmp(value, "-Infinity");
            if (!strcmp(value, "true") || !strcmp(value, "false")) parsed = js_bool(!strcmp(value, "true"));
            else if (numeric) {
                if (!option_number(value, &number)) {
                    failure = "invalid or out-of-range option number";
                    goto failed;
                }
                parsed = js_num(number);
            } else parsed = js_strn(s->js, value, count);
        }
        free(value);
        value = NULL;
        if (js_has_exception(s->js)) {
            failure = "cannot allocate option value";
            goto failed;
        }
        if (!option_put(s, result, name, parsed)) {
            failure = "too many options or out of memory";
            goto failed;
        }
        name = NULL;
        parsed = js_undefined();
        if (*p) ++p;
    }
    return 1;
failed: {
    char message[192];
    snprintf(message, sizeof(message), "invalid script options at byte %zu: %s", (size_t)(p - origin), failure);
    set_error(s, message);
}
    free(name);
    free(value);
    js_release(s->js, parsed);
    options_free(s, result);
    return 0;
}

/* All script operations use the abstract target, including dump/rebuild. */
static xxdebugscript_status target_read(xxdebug_script *s, uint64_t a, void *b, size_t n, size_t *got)
{
    return s->target.ops->read_memory(s->target.context, a, b, n, got);
}
static xxdebugscript_status target_write(xxdebug_script *s, uint64_t a, const void *b, size_t n, size_t *got)
{
    return s->target.ops->write_memory(s->target.context, a, b, n, got);
}
static xxdebugscript_status target_get_mode(xxdebug_script *s, xxdebugscript_mode *mode)
{
    return s->target.ops->get_mode(s->target.context, mode);
}
static xxdebugscript_status target_get_registers(xxdebug_script *s, xxdebugscript_registers *r)
{
    return s->target.ops->get_registers(s->target.context, r);
}
static xxdebugscript_status target_set_registers(xxdebug_script *s, const xxdebugscript_registers *r)
{
    return s->target.ops->set_registers(s->target.context, r);
}
static xxdebugscript_status target_remove_breakpoint(xxdebug_script *s, uint32_t id)
{
    return s->target.ops->remove_breakpoint(s->target.context, id);
}
static const char *target_symbol_name(xxdebug_script *s, uint64_t address)
{
    return s->target.ops->symbol_name ? s->target.ops->symbol_name(s->target.context, address) : NULL;
}
static const char *target_status_string(xxdebug_script *s, xxdebugscript_status status)
{
    const char *text = s->target.ops->status_string ? s->target.ops->status_string(status) : NULL;
    if (text) return text;
    switch (status) {
        case XXDEBUGSCRIPT_OK: return "success";
        case XXDEBUGSCRIPT_E_INVALID_ARGUMENT: return "invalid argument";
        case XXDEBUGSCRIPT_E_UNSUPPORTED: return "unsupported operation";
        case XXDEBUGSCRIPT_E_NOT_FOUND: return "not found";
        case XXDEBUGSCRIPT_E_OUT_OF_MEMORY: return "out of memory";
        case XXDEBUGSCRIPT_E_IO: return "I/O error";
        case XXDEBUGSCRIPT_E_STATE: return "invalid target state";
        case XXDEBUGSCRIPT_E_TIMEOUT: return "target timeout";
        case XXDEBUGSCRIPT_E_ACCESS: return "memory access error";
        case XXDEBUGSCRIPT_E_BAD_IMAGE: return "invalid image";
        case XXDEBUGSCRIPT_E_NO_COMMAND_LINE: return "target has no command line, remove program arguments";
        default: return "target error";
    }
}

/* ------------------------------------------------------------ PE parse  */

static void pe_parse(PeView *pe, const uint8_t *data, size_t size)
{
    uint32_t nt, opt, sects;
    int i;

    memset(pe, 0, sizeof(*pe));
    if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') return;
    nt = rd32(data + 0x3c);
    if ((size_t)nt + 24 > size) return;
    if (data[nt] != 'P' || data[nt + 1] != 'E' || data[nt + 2] || data[nt + 3]) return;
    if (size - ((size_t)nt + 24) < 64 || rd16(data + nt + 20) < 64) return;
    if (rd16(data + nt + 24) != 0x10b && rd16(data + nt + 24) != 0x20b) return;
    pe->is_pe = 1;
    pe->nt_offset = nt;
    pe->machine = rd16(data + nt + 4);
    pe->section_count = rd16(data + nt + 6);
    opt = nt + 24;
    pe->opt_magic = rd16(data + opt);
    pe->is64 = pe->opt_magic == 0x20b;
    pe->entry_rva = rd32(data + opt + 16);
    pe->section_alignment = rd32(data + opt + 32);
    pe->file_alignment = rd32(data + opt + 36);
    if (pe->is64) {
        pe->image_base = (uint64_t)rd32(data + opt + 24) | ((uint64_t)rd32(data + opt + 28) << 32);
        pe->size_of_headers = rd32(data + opt + 60);
    } else {
        pe->image_base = rd32(data + opt + 28);
        pe->size_of_headers = rd32(data + opt + 60);
    }
    sects = opt + rd16(data + nt + 20);
    if (pe->section_count > 96) pe->section_count = 96;
    for (i = 0; i < pe->section_count; i++) {
        const uint8_t *sh = data + sects + (size_t)i * 40;
        if ((size_t)(sects + (size_t)(i + 1) * 40) > size) {
            pe->section_count = (uint16_t)i;
            break;
        }
        memcpy(pe->sections[i].name, sh, 8);
        pe->sections[i].name[8] = 0;
        pe->sections[i].vsize = rd32(sh + 8);
        pe->sections[i].va = rd32(sh + 12);
        pe->sections[i].rawsize = rd32(sh + 16);
        pe->sections[i].raw = rd32(sh + 20);
    }
}

#define XXDEBUGSCRIPT_SIG_MAX 256u
#define XXDEBUGSCRIPT_SIG_WINDOW (1u << 20) /* 1 MiB read window */

static int sig_nibble(char c, unsigned *value, unsigned *mask)
{
    if (c >= '0' && c <= '9') {
        *value = (unsigned)(c - '0');
        *mask = 0xFu;
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *value = (unsigned)(c - 'a' + 10);
        *mask = 0xFu;
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *value = (unsigned)(c - 'A' + 10);
        *mask = 0xFu;
        return 1;
    }
    if (c == '?' || c == '*') {
        *value = 0u;
        *mask = 0u;
        return 1;
    }
    return 0;
}

/* Parse "48 8B ?? C3" / "488B??C3" / "4?" into value and mask bytes. */
static int sig_parse(const char *sig, uint8_t *val, uint8_t *msk, size_t *len)
{
    size_t n = 0;
    while (*sig) {
        unsigned hv, hm, lv, lm;
        while (*sig == ' ' || *sig == '\t') ++sig;
        if (!*sig) break;
        if (!sig_nibble(*sig++, &hv, &hm)) return 0;
        if (*sig == ' ' || *sig == '\t' || *sig == '\0') {
            /* a lone nibble token means a whole wildcard byte only for '?' */
            return 0; /* require byte pairs, keeps parsing unambiguous */
        }
        if (!sig_nibble(*sig++, &lv, &lm)) return 0;
        if (n >= XXDEBUGSCRIPT_SIG_MAX) return 0;
        val[n] = (uint8_t)((hv << 4) | lv);
        msk[n] = (uint8_t)((hm << 4) | lm);
        ++n;
    }
    *len = n;
    return n != 0;
}

static int sig_match(const uint8_t *p, const uint8_t *val, const uint8_t *msk, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i)
        if (((p[i] ^ val[i]) & msk[i]) != 0) return 0;
    return 1;
}

/* Search one buffer; returns the match offset or -1. Anchors on the longest
 * fully-fixed run via xxfclib's SIMD byte search, then verifies the mask. */
static int64_t sig_search_buffer(const uint8_t *buf, size_t n, const uint8_t *val, const uint8_t *msk, size_t len, size_t aoff, size_t alen)
{
    if (n < len) return -1;
    if (alen == 0) {
        /* No fixed byte to anchor on: verify every position. */
        size_t i;
        for (i = 0; i + len <= n; ++i)
            if (sig_match(buf + i, val, msk, len)) return (int64_t)i;
        return -1;
    }
    {
        size_t pos = 0;
        for (;;) {
            int64_t rel = xx_data_find_bytes(buf, n, pos, val + aoff, alen, NULL);
            int64_t cand;
            if (rel < 0) return -1;
            cand = rel - (int64_t)aoff;
            if (cand >= 0 && (size_t)cand + len <= n && sig_match(buf + cand, val, msk, len)) {
                return cand;
            }
            pos = (size_t)rel + 1;
            if (pos + len > n + aoff) return -1;
        }
    }
}

static xxdebugscript_status scan_signature(xxdebug_script *s, uint64_t start, uint64_t size, const char *signature, uint64_t *found_address)
{
    uint8_t val[XXDEBUGSCRIPT_SIG_MAX], msk[XXDEBUGSCRIPT_SIG_MAX];
    size_t len = 0, aoff = 0, alen = 0, best = 0, run = 0, i, carry = 0;
    uint8_t *buf;
    uint64_t cur, endp;

    if (found_address == NULL || s == NULL || signature == NULL || size == 0) {
        return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    }
    if (!sig_parse(signature, val, msk, &len)) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;

    /* Longest run of fully-fixed bytes = the SIMD anchor. */
    for (i = 0; i < len; ++i) {
        if (msk[i] == 0xFF) {
            if (++run > best) {
                best = run;
                aoff = i + 1 - run;
            }
        } else {
            run = 0;
        }
    }
    alen = best;

    buf = (uint8_t *)malloc(XXDEBUGSCRIPT_SIG_WINDOW + XXDEBUGSCRIPT_SIG_MAX - 1u);
    if (buf == NULL) return XXDEBUGSCRIPT_E_OUT_OF_MEMORY;

    cur = start;
    endp = (size > UINT64_MAX - start) ? UINT64_MAX : start + size;
    while (cur < endp) {
        size_t want = endp - cur > XXDEBUGSCRIPT_SIG_WINDOW ? XXDEBUGSCRIPT_SIG_WINDOW : (size_t)(endp - cur);
        size_t got = 0, total;
        int64_t hit;
        target_read(s, cur, buf + carry, want, &got);
        if (got > want) {
            free(buf);
            return XXDEBUGSCRIPT_E_IO;
        }
        if (!got) {
            uint64_t skip = 0x1000u - (cur & 0xfffu);
            cur += skip < endp - cur ? skip : endp - cur;
            carry = 0;
            continue;
        }
        total = carry + got;
        hit = sig_search_buffer(buf, total, val, msk, len, aoff, alen);
        if (hit >= 0) {
            *found_address = cur - carry + (uint64_t)hit;
            free(buf);
            return XXDEBUGSCRIPT_OK;
        }
        cur += got;
        /* A partial read can be followed by another readable chunk. Retain
         * the trailing pattern prefix until a read actually reports a hole. */
        carry = total < len - 1u ? total : len - 1u;
        if (carry) memmove(buf, buf + total - carry, carry);
    }
    free(buf);
    return XXDEBUGSCRIPT_E_NOT_FOUND;
}

static xxdebugscript_status target_find_signature(xxdebug_script *s, uint64_t start, uint64_t size, const char *signature, uint64_t *found)
{
    if (s->target.ops->find_signature) return s->target.ops->find_signature(s->target.context, start, size, signature, found);
    return scan_signature(s, start, size, signature, found);
}

/* ------------------------------------------------------------ registers  */

/* Map a register name to a slot in xxdebugscript_registers. Returns:
 * 0 gpr[idx], 1 linear PC, 2 flags, 3 segment, 4 logical IP, -1 unknown. */
static int reg_slot(const char *name, int *gpr)
{
    static const char *const g[16] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    char lower[16];
    size_t i;
    *gpr = -1;
    for (i = 0; name[i] && i < sizeof(lower) - 1; i++) {
        char c = name[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    lower[i] = 0;
    {
        static const char *const segments[6] = {"es", "cs", "ss", "ds", "fs", "gs"};
        for (i = 0; i < 6; ++i)
            if (!strcmp(lower, segments[i])) {
                *gpr = (int)i;
                return 3;
            }
    }
    if (!strcmp(lower, "ip_offset")) return 4;
    if (!strcmp(lower, "pc")) return 1;
    if (!strcmp(lower, "ip") || !strcmp(lower, "eip") || !strcmp(lower, "rip")) return 1;
    if (!strcmp(lower, "flags") || !strcmp(lower, "eflags") || !strcmp(lower, "rflags")) return 2;
    /* strip an e/r prefix on the classic eight (eax, rax, ...). */
    {
        const char *core = lower;
        if ((lower[0] == 'e' || lower[0] == 'r') && lower[1] && lower[2] && !lower[3]) core = lower + 1;
        for (i = 0; i < 16; i++) {
            if (!strcmp(core, g[i]) || !strcmp(lower, g[i])) {
                *gpr = (int)i;
                return 0;
            }
        }
    }
    return -1;
}

/* ARM register names are resolved independently from the x86 aliases.
 * Return 0 for x/w, 1 PC, 2 SP, 3 CPSR, 4 FPSR, 5 FPCR, 6 XZR/WZR. */
static int arm_reg_slot(const char *name, int *gpr, int *narrow)
{
    char lower[16];
    size_t i;
    unsigned index = 0;
    *gpr = -1;
    *narrow = 0;
    if (name == NULL) return -1;
    for (i = 0; name[i] && i < sizeof(lower) - 1u; ++i) {
        char c = name[i];
        lower[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
    }
    if (name[i] != '\0') return -1;
    lower[i] = '\0';
    if (!strcmp(lower, "pc")) return 1;
    if (!strcmp(lower, "sp") || !strcmp(lower, "wsp")) {
        *narrow = lower[0] == 'w';
        return 2;
    }
    if (!strcmp(lower, "cpsr") || !strcmp(lower, "flags")) return 3;
    if (!strcmp(lower, "fpsr")) return 4;
    if (!strcmp(lower, "fpcr")) return 5;
    if (!strcmp(lower, "xzr") || !strcmp(lower, "wzr")) return 6;
    if (!strcmp(lower, "fp")) {
        *gpr = 29;
        return 0;
    }
    if (!strcmp(lower, "lr")) {
        *gpr = 30;
        return 0;
    }
    if ((lower[0] != 'x' && lower[0] != 'w') || lower[1] == '\0') return -1;
    *narrow = lower[0] == 'w';
    for (i = 1; lower[i] != '\0'; ++i) {
        if (lower[i] < '0' || lower[i] > '9') return -1;
        index = index * 10u + (unsigned)(lower[i] - '0');
        if (index > 30u) return -1;
    }
    *gpr = (int)index;
    return 0;
}

static int riscv_reg_slot(const char *name, unsigned *shift, uint64_t *mask)
{
    static const char *const names[] = {
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6", "pc"
    };
    static const struct { const char *name; unsigned shift, mask; } fields[] = {
        {"fcsr", 0, 255}, {"frm", 5, 7}, {"fflags", 0, 31}, {"nv", 4, 1},
        {"dz", 3, 1}, {"of", 2, 1}, {"uf", 1, 1}, {"nx", 0, 1}
    };
    char lower[7];
    size_t i;
    for (i = 0; i < sizeof(lower) - 1 && name[i]; ++i)
        lower[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] - 'A' + 'a') : name[i];
    if (name[i]) return -1;
    lower[i] = 0;
    for (size_t field = 0; field < sizeof(fields) / sizeof(*fields); ++field) {
        if (strcmp(lower, fields[field].name)) continue;
        *shift = fields[field].shift;
        *mask = fields[field].mask;
        return 33;
    }
    if (!strcmp(lower, "fp")) return 8;
    if (!strcmp(lower, "ip")) return 32;
    if (lower[0] == 'x' && (i == 2 || i == 3)) {
        int n = 0;
        for (size_t j = 1; j < i; ++j) {
            if (lower[j] < '0' || lower[j] > '9') return -1;
            n = n * 10 + lower[j] - '0';
        }
        return n < 32 ? n : -1;
    }
    for (i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (!strcmp(names[i], lower)) return (int)i;
    return -1;
}

static int mode_big_endian(xxdebugscript_mode mode)
{
    return mode == XXDEBUGSCRIPT_MODE_MIPS32_BE || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE ||
           mode == XXDEBUGSCRIPT_MODE_PPC32_BE || mode == XXDEBUGSCRIPT_MODE_PPC64_BE ||
           mode == XXDEBUGSCRIPT_MODE_MC6800 || mode == XXDEBUGSCRIPT_MODE_MC6809 ||
           mode == XXDEBUGSCRIPT_MODE_M68K || mode == XXDEBUGSCRIPT_MODE_SPU || xxdebugscript_mode_is_sparc(mode);
}

static int script_big_endian(xxdebug_script *s)
{
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    return target_get_mode(s, &mode) == XXDEBUGSCRIPT_OK && mode_big_endian(mode);
}

static int mips_reg_slot(const char *name, xxdebugscript_mode mode)
{
    static const char *const aliases[32] = {"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
                                            "s0",   "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"};
    char lower[16];
    unsigned i, number = 0;
    if (*name == '$') ++name;
    for (i = 0; name[i] && i < sizeof(lower) - 1; ++i) lower[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] - 'A' + 'a') : name[i];
    if (name[i]) return -1;
    lower[i] = 0;
    if (!strcmp(lower, "pc") || !strcmp(lower, "ip")) return 32;
    if (!strcmp(lower, "hi")) return 33;
    if (!strcmp(lower, "lo")) return 34;
    if (!strcmp(lower, "s8")) return 30;
    if (mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        /* n64 has eight argument registers and t0..t3 are r12..r15. */
        if (lower[0] == 'a' && lower[1] >= '4' && lower[1] <= '7' && !lower[2]) return 4 + lower[1] - '0';
        if (lower[0] == 't' && lower[1] >= '0' && lower[1] <= '3' && !lower[2]) return 12 + lower[1] - '0';
        if (lower[0] == 't' && lower[1] >= '4' && lower[1] <= '7' && !lower[2]) return -1;
    }
    for (i = 0; i < 32; ++i)
        if (!strcmp(lower, aliases[i])) return (int)i;
    i = lower[0] == 'r' ? 1 : 0;
    if (!lower[i]) return -1;
    for (; lower[i]; ++i) {
        if (lower[i] < '0' || lower[i] > '9') return -1;
        number = number * 10 + (unsigned)(lower[i] - '0');
        if (number > 31) return -1;
    }
    return (int)number;
}

/* 0..15 are R registers, 16 is CPSR. ARM's IP alias is R12. */
static int arm32_reg_slot(const char *name)
{
    char lower[16];
    size_t i;
    unsigned index = 0;
    for (i = 0; name[i] && i < sizeof(lower) - 1u; ++i) lower[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] - 'A' + 'a') : name[i];
    if (name[i]) return -1;
    lower[i] = 0;
    if (!strcmp(lower, "pc")) return 15;
    if (!strcmp(lower, "sp")) return 13;
    if (!strcmp(lower, "lr")) return 14;
    if (!strcmp(lower, "ip")) return 12;
    if (!strcmp(lower, "fp")) return 11;
    if (!strcmp(lower, "sl")) return 10;
    if (!strcmp(lower, "sb")) return 9;
    if (!strcmp(lower, "cpsr") || !strcmp(lower, "flags")) return 16;
    if (lower[0] != 'r' || !lower[1]) return -1;
    for (i = 1; lower[i]; ++i) {
        if (lower[i] < '0' || lower[i] > '9') return -1;
        index = index * 10u + (unsigned)(lower[i] - '0');
        if (index > 15u) return -1;
    }
    return (int)index;
}

/* M68K: 0-7 D0-D7 (data), 8-15 A0-A7 (address), 32 PC, 33 SR/flags, 34 CCR.
 * "sp" and "a7" both map to gpr index 15. */
static int m68k_reg_slot(const char *name)
{
    char lower[8];
    size_t i;
    if (name == NULL) return -1;
    for (i = 0; name[i] && i < sizeof(lower) - 1u; ++i)
        lower[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] - 'A' + 'a') : name[i];
    if (name[i]) return -1;
    lower[i] = '\0';
    if (!strcmp(lower, "pc")) return 32;
    if (!strcmp(lower, "sr") || !strcmp(lower, "flags")) return 33;
    if (!strcmp(lower, "ccr")) return 34;
    if (!strcmp(lower, "sp")) return 15;
    if (lower[0] == 'd' && lower[1] >= '0' && lower[1] <= '7' && !lower[2]) return lower[1] - '0';
    if (lower[0] == 'a' && lower[1] >= '0' && lower[1] <= '7' && !lower[2]) return 8 + (lower[1] - '0');
    return -1;
}

static int numbered_gpr_value(const xxdebugscript_registers *r, const char *key, size_t length, uint64_t *out)
{
    if ((length != 2 && length != 3) || key[0] != 'r' || key[1] < '0' || key[1] > '9') return 0;
    unsigned n = key[1] - '0';
    if (length == 3) {
        if (!n || key[2] < '0' || key[2] > '9') return 0;
        n = n * 10 + (key[2] - '0');
    }
    if (n >= 32) return 0;
    *out = r->gpr[n];
    return 1;
}

static int sparc_value(const xxdebugscript_registers *r, const char *name, uint64_t *out)
{
    static const char banks[] = "goli", bits[] = "cvzn";
    char key[6];
    size_t i;
    for (i = 0; name[i] && i < sizeof(key) - 1; ++i)
        key[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] + 'a' - 'A') : name[i];
    if (name[i]) return 0;
    key[i] = 0;
    if (!strcmp(key, "pc") || !strcmp(key, "ip")) *out = r->pc;
    else if (!strcmp(key, "npc")) *out = r->hi;
    else if (!strcmp(key, "sp")) *out = r->sp;
    else if (!strcmp(key, "fp")) *out = r->gpr[30];
    else if (!strcmp(key, "fsr")) *out = r->lo;
    else if (!strcmp(key, "y")) *out = r->fpsr;
    else if (!strcmp(key, "ccr") || !strcmp(key, "flags")) *out = r->flags;
    else if (!strncmp(key, "icc", 3) || (r->mode == XXDEBUGSCRIPT_MODE_SPARC64 && !strncmp(key, "xcc", 3))) {
        unsigned shift = key[0] == 'x' ? 4 : 0;
        if (i == 3) *out = (r->flags >> shift) & 15u;
        else {
            const char *bit = i == 5 && key[3] == '_' ? strchr(bits, key[4]) : NULL;
            if (!bit) return 0;
            *out = (r->flags >> (shift + (unsigned)(bit - bits))) & 1u;
        }
    } else if (i == 2 && key[1] >= '0' && key[1] <= '7' && strchr(banks, key[0])) {
        *out = r->gpr[8 * (strchr(banks, key[0]) - banks) + key[1] - '0'];
    } else return numbered_gpr_value(r, key, i, out);
    return 1;
}

static int ppc_value(const xxdebugscript_registers *r, const char *name, uint64_t *out)
{
    char key[6];
    size_t i;
    for (i = 0; name[i] && i < sizeof(key) - 1; ++i)
        key[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] + 'a' - 'A') : name[i];
    if (name[i]) return 0;
    key[i] = 0;
    if (!strcmp(key, "pc") || !strcmp(key, "ip")) *out = r->pc;
    else if (!strcmp(key, "sp")) *out = r->sp;
    else if (!strcmp(key, "toc")) *out = r->gpr[2];
    else if (!strcmp(key, "lr")) *out = r->hi;
    else if (!strcmp(key, "ctr")) *out = r->lo;
    else if (!strcmp(key, "cr")) *out = (uint32_t)r->flags;
    else if (!strcmp(key, "xer")) *out = r->flags >> 32;
    else if (i == 3 && !strncmp(key, "cr", 2) && key[2] >= '0' && key[2] <= '7')
        *out = (r->flags >> (4 * ('7' - key[2]))) & 15;
    else return numbered_gpr_value(r, key, i, out);
    return 1;
}

/* A type query must also work for slots without a readable scalar value. */
static int managed_value(xxdebug_script *s, const char *name, uint64_t *out, const char **slot_type)
{
    const xxdebugscript_target_ops *ops = s->target.ops;
    xxdebugscript_registers r;
    char key[16];
    size_t i;
    for (i = 0; name[i] && i < sizeof(key) - 1; ++i)
        key[i] = name[i] >= 'a' && name[i] <= 'z' ? (char)(name[i] - 'a' + 'A') : name[i];
    if (!i || name[i] || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
    key[i] = 0;
    int dex = r.mode == XXDEBUGSCRIPT_MODE_DALVIK;
    if (slot_type && (dex || !strchr("ALS", key[0]) || key[1] < '0' || key[1] > '9')) return 0;
    if (!strcmp(key, "PC")) *out = r.pc;
    else if (!strcmp(key, "SP")) *out = r.sp;
    else if (!strcmp(key, "METHOD")) *out = r.gpr[0];
    else if (!strcmp(key, dex ? "VCOUNT" : "TOKEN")) *out = r.gpr[1];
    else if (!strcmp(key, dex ? "INPUTS" : "ARGS")) *out = r.gpr[2];
    else if (!dex && !strcmp(key, "LOCALS")) *out = r.gpr[3];
    else if (!dex && !strcmp(key, "DEPTH")) *out = r.gpr[4];
    else {
        char bank = key[0];
        unsigned index = 0;
        if (ops->abi_version < 10 || !ops->get_scalar || !strchr(dex ? "VP" : "ALS", bank)) return 0;
        if (key[1] < '0' || key[1] > '9' || (key[1] == '0' && key[2] >= '0' && key[2] <= '9')) return 0;
        for (i = 1; key[i] >= '0' && key[i] <= '9'; ++i) {
            index = index * 10 + (unsigned)(key[i] - '0');
            if (index > UINT16_MAX) return 0;
        }
        if (dex) {
            if (key[i] || index >= r.gpr[1]) return 0;
            if (bank == 'P') {
                if (index >= r.gpr[2] || r.gpr[2] > r.gpr[1]) return 0;
                index += (unsigned)(r.gpr[1] - r.gpr[2]);
                bank = 'V';
            }
        } else {
            if (index >= r.gpr[bank == 'A' ? 2 : bank == 'L' ? 3 : 4]) return 0;
            if (key[i] || slot_type) {
                static const char *const types[] = {".NA", ".I4", ".I8", ".F64", ".OBJ", ".NAT", ".REF"};
                uint64_t kind;
                if (ops->get_scalar(s->target.context, (char)(bank + 'a' - 'A'), index, &kind) != XXDEBUGSCRIPT_OK ||
                    kind >= sizeof(types) / sizeof(types[0]) || (key[i] && strcmp(key + i, types[kind]))) return 0;
                if (slot_type) {
                    *slot_type = types[kind] + 1;
                    return 1;
                }
            }
        }
        return ops->get_scalar(s->target.context, bank, index, out) == XXDEBUGSCRIPT_OK;
    }
    return 1;
}

static int cpm_value(const xxdebugscript_registers *r, const char *name, uint64_t *out)
{
    static const char *const pairs[] = {"AF", "BC", "DE", "HL", "IX", "IY"};
    static const char *const zflags[] = {"CF", "NF", "P/V", "", "HF", "", "ZF", "SF"};
    static const char *const iflags[] = {"CF", "", "PF", "", "AC", "", "ZF", "SF"};
    int z80 = r->mode == XXDEBUGSCRIPT_MODE_Z80;
    char key[4];
    size_t i;
    for (i = 0; name[i] && i < 3; ++i)
        key[i] = name[i] >= 'a' && name[i] <= 'z' ? (char)(name[i] - 'a' + 'A') : name[i];
    if (!i || name[i]) return 0;
    key[i] = 0;
    if (!strcmp(key, "PC")) *out = r->pc;
    else if (!strcmp(key, "SP")) *out = r->sp;
    else {
        for (unsigned j = 0; j < (z80 ? 6u : 4u); ++j) {
            if (!strcmp(key, pairs[j])) {
                *out = r->gpr[j];
                return 1;
            }
            if (i == 1 && j < 4 && (key[0] == pairs[j][0] || key[0] == pairs[j][1])) {
                *out = (r->gpr[j] >> (key[0] == pairs[j][0] ? 8 : 0)) & 255u;
                return 1;
            }
        }
        if (z80 && !strcmp(key, "PV")) strcpy(key, "P/V");
        for (unsigned j = 0; j < 8; ++j) {
            if (!strcmp(key, z80 ? zflags[j] : iflags[j])) {
                *out = (r->flags >> j) & 1u;
                return 1;
            }
        }
        return 0;
    }
    return 1;
}

static int retro_value(const xxdebugscript_registers *r, const char *name, uint64_t *out)
{
    int mos = r->mode == XXDEBUGSCRIPT_MODE_MOS6502, nine = r->mode == XXDEBUGSCRIPT_MODE_MC6809;
    char key[3];
    size_t i;
    for (i = 0; name[i] && i < 2; ++i)
        key[i] = name[i] >= 'a' && name[i] <= 'z' ? (char)(name[i] - 'a' + 'A') : name[i];
    if (!i || name[i]) return 0;
    key[i] = 0;
    if (!strcmp(key, "PC")) *out = r->pc;
    else if (!strcmp(key, "SP")) *out = r->sp;
    else if (!strcmp(key, mos ? "P" : "CC")) *out = r->flags;
    else if (!strcmp(key, "A")) *out = r->gpr[0];
    else if (!strcmp(key, "X")) *out = r->gpr[1];
    else if (!strcmp(key, "S")) *out = r->gpr[2];
    else if ((mos || nine) && !strcmp(key, "Y")) *out = r->gpr[3];
    else if (!mos && !strcmp(key, "B")) *out = r->gpr[4];
    else if (nine && !strcmp(key, "U")) *out = r->gpr[5];
    else if (nine && !strcmp(key, "DP")) *out = r->gpr[6];
    else if (nine && !strcmp(key, "D")) *out = (r->gpr[0] << 8) | r->gpr[4];
    else {
        const char *bits = mos ? "CZID--VN" : nine ? "CVZNIHFE" : "CVZNIH";
        const char *bit = strchr(bits, key[0]);
        if (i != 1 || !bit || key[0] == '-') return 0;
        *out = (r->flags >> (bit - bits)) & 1u;
    }
    return 1;
}

static int ia64_value(xxdebug_script *s, const char *name, uint64_t *out)
{
    const xxdebugscript_target_ops *ops = s->target.ops;
    xxdebugscript_registers r;
    char key[7];
    size_t i;
    for (i = 0; name[i] && i < sizeof(key) - 1; ++i)
        key[i] = name[i] >= 'a' && name[i] <= 'z' ? (char)(name[i] - 'a' + 'A') : name[i];
    if (name[i] || !i) return 0;
    key[i] = 0;
    if ((key[0] == 'R' || key[0] == 'B' || key[0] == 'P') && key[1] >= '0' && key[1] <= '9') {
        unsigned index = 0;
        if (key[1] == '0' && key[2]) return 0;
        for (i = 1; key[i]; ++i) {
            if (key[i] < '0' || key[i] > '9') return 0;
            index = index * 10 + (unsigned)(key[i] - '0');
        }
        if (key[0] == 'B' || (key[0] == 'R' && index >= 32)) {
            if (index >= (key[0] == 'B' ? 8u : 128u)) return 0;
            return ops->abi_version >= 10 && ops->get_scalar &&
                   ops->get_scalar(s->target.context, key[0], index, out) == XXDEBUGSCRIPT_OK;
        }
        if (index >= 64 || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        *out = key[0] == 'P' ? (r.flags >> index) & 1u : r.gpr[index];
        return 1;
    }
    if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
    if (!strcmp(key, "IP") || !strcmp(key, "PC")) *out = r.ip;
    else if (!strcmp(key, "SLOT")) *out = r.ip & 15u;
    else if (!strcmp(key, "BUNDLE")) *out = r.ip & ~UINT64_C(15);
    else if (!strcmp(key, "SP")) *out = r.sp;
    else if (!strcmp(key, "GP")) *out = r.gpr[1];
    else if (!strcmp(key, "PR")) *out = r.flags;
    else if (!strcmp(key, "PFS")) *out = r.hi;
    else if (!strcmp(key, "SOF")) *out = r.lo & 255u;
    else if (!strcmp(key, "SOL")) *out = (r.lo >> 8) & 255u;
    else return 0;
    return 1;
}

static int spu_value(xxdebug_script *s, const char *name, uint64_t *out)
{
    const xxdebugscript_target_ops *ops = s->target.ops;
    char key[8];
    uint8_t bytes[16];
    unsigned index = 0, word = 0;
    size_t i;
    for (i = 0; name[i] && i < sizeof(key) - 1; ++i)
        key[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] + 'a' - 'A') : name[i];
    if (name[i]) return 0;
    key[i] = 0;
    if (!strcmp(key, "pc") || !strcmp(key, "sp") || !strcmp(key, "stop")) {
        xxdebugscript_registers r;
        if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        *out = !strcmp(key, "pc") ? r.pc : !strcmp(key, "sp") ? r.sp : r.flags;
        return 1;
    }
    if (strcmp(key, "lr")) {
        if ((key[0] != 'v' && key[0] != 'r') || key[1] < '0' || key[1] > '9') return 0;
        for (i = 1; key[i] >= '0' && key[i] <= '9'; ++i) {
            if (i > 1 && key[1] == '0') return 0;
            index = 10 * index + (unsigned)(key[i] - '0');
            if (index >= 128) return 0;
        }
        if (key[i]) {
            if (key[i] != '.' || key[i + 1] < '0' || key[i + 1] > '3' || key[i + 2]) return 0;
            word = (unsigned)(key[i + 1] - '0');
        }
    }
    if (ops->abi_version < 9 || !ops->get_vector128 || ops->get_vector128(s->target.context, index, bytes) != XXDEBUGSCRIPT_OK) return 0;
    *out = xxdebugscript_spu_word(bytes + word * 4);
    return 1;
}

static int reg_get(xxdebug_script *s, const char *name, uint64_t *out)
{
    xxdebugscript_registers r;
    int gpr, kind;
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    if (!name || target_get_mode(s, &mode) != XXDEBUGSCRIPT_OK) return 0;
    if (xxdebugscript_mode_is_managed(mode)) return managed_value(s, name, out, NULL);
    if (xxdebugscript_mode_is_cpm(mode)) return target_get_registers(s, &r) == XXDEBUGSCRIPT_OK && cpm_value(&r, name, out);
    if (xxdebugscript_mode_is_8bit(mode)) return target_get_registers(s, &r) == XXDEBUGSCRIPT_OK && retro_value(&r, name, out);
    if (mode == XXDEBUGSCRIPT_MODE_IA64) return ia64_value(s, name, out);
    if (mode == XXDEBUGSCRIPT_MODE_SPU) return spu_value(s, name, out);
    if (xxdebugscript_mode_is_sparc(mode)) return target_get_registers(s, &r) == XXDEBUGSCRIPT_OK && sparc_value(&r, name, out);
    if (xxdebugscript_mode_is_ppc(mode)) return target_get_registers(s, &r) == XXDEBUGSCRIPT_OK && ppc_value(&r, name, out);
    if (mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        unsigned shift = 0;
        uint64_t mask = 0;
        kind = riscv_reg_slot(name, &shift, &mask);
        if (kind < 0 || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        if (kind == 33) *out = (r.flags >> shift) & mask;
        else *out = kind == 32 ? r.pc : kind == 2 ? r.sp : r.gpr[kind];
        return 1;
    }
    if (mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE || mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        kind = mips_reg_slot(name, r.mode);
        if (kind < 0) return 0;
        *out = kind == 32 ? r.pc : kind == 33 ? r.hi : kind == 34 ? r.lo : kind == 29 ? r.sp : r.gpr[kind];
        if (r.mode == XXDEBUGSCRIPT_MODE_MIPS32 || r.mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) *out = (uint32_t)*out;
        return 1;
    }
    if (mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        kind = arm32_reg_slot(name);
        if (kind < 0 || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        *out = (uint32_t)(kind == 16 ? r.flags : kind == 15 ? r.pc : kind == 13 ? r.sp : r.gpr[kind]);
        return 1;
    }
    if (mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM64E) {
        xxdebugscript_registers arm;
        int narrow;
        kind = arm_reg_slot(name, &gpr, &narrow);
        if (kind < 0 || target_get_registers(s, &arm) != XXDEBUGSCRIPT_OK) return 0;
        switch (kind) {
            case 0: *out = arm.gpr[gpr]; break;
            case 1: *out = arm.pc; break;
            case 2: *out = arm.sp; break;
            case 3: *out = arm.flags; break;
            case 4: *out = arm.fpsr; break;
            case 5: *out = arm.fpcr; break;
            default: *out = 0; break;
        }
        if (narrow) *out = (uint32_t)*out;
        return 1;
    }
    if (mode == XXDEBUGSCRIPT_MODE_M68K) {
        if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        kind = m68k_reg_slot(name);
        if (kind < 0) return 0;
        *out = (uint32_t)(kind == 32 ? r.pc : kind == 33 ? r.flags : kind == 34 ? (r.flags & 0xffu) : kind == 15 ? r.sp : r.gpr[kind]);
        return 1;
    }
    if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
    kind = reg_slot(name, &gpr);
    if (kind == 1) {
        *out = r.pc;
        return 1;
    }
    if (kind == 2) {
        *out = r.flags;
        return 1;
    }
    if (kind == 3) {
        *out = r.segments[gpr];
        return 1;
    }
    if (kind == 4) {
        *out = r.ip;
        return 1;
    }
    if (kind == 0) {
        *out = r.gpr[gpr];
        return 1;
    }
    return 0;
}

static int reg_set(xxdebug_script *s, const char *name, uint64_t value)
{
    xxdebugscript_registers r;
    int gpr, kind;
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    if (!name || target_get_mode(s, &mode) != XXDEBUGSCRIPT_OK) return 0;
    if (xxdebugscript_registers_read_only(mode)) return 0;
    if (mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_RISCV64) {
        unsigned shift = 0;
        uint64_t mask = 0;
        kind = riscv_reg_slot(name, &shift, &mask);
        if (kind <= 0 || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        if (kind == 32) r.pc = r.ip = value;
        else if (kind == 33) {
            if (value > mask) return 0;
            r.flags = (r.flags & ~(mask << shift)) | (value << shift);
        } else {
            r.gpr[kind] = value;
            if (kind == 2) r.sp = value;
        }
        return target_set_registers(s, &r) == XXDEBUGSCRIPT_OK;
    }
    if (mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE || mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE) {
        if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        kind = mips_reg_slot(name, r.mode);
        if (kind < 0) return 0;
        if (r.mode == XXDEBUGSCRIPT_MODE_MIPS32 || r.mode == XXDEBUGSCRIPT_MODE_MIPS32_BE) value = (uint32_t)value;
        if (kind == 32) r.pc = r.ip = value;
        else if (kind == 33) r.hi = value;
        else if (kind == 34) r.lo = value;
        else if (kind) {
            r.gpr[kind] = value;
            if (kind == 29) r.sp = value;
        }
        return target_set_registers(s, &r) == XXDEBUGSCRIPT_OK;
    }
    if (mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
        kind = arm32_reg_slot(name);
        if (kind < 0 || target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        value = (uint32_t)value;
        if (kind == 16) r.flags = value;
        else {
            r.gpr[kind] = value;
            if (kind == 15) r.pc = value;
            if (kind == 13) r.sp = value;
        }
        return target_set_registers(s, &r) == XXDEBUGSCRIPT_OK;
    }
    if (mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM64E) {
        xxdebugscript_registers arm;
        int narrow;
        kind = arm_reg_slot(name, &gpr, &narrow);
        if (kind < 0 || target_get_registers(s, &arm) != XXDEBUGSCRIPT_OK) return 0;
        if (narrow) value = (uint32_t)value;
        switch (kind) {
            case 0: arm.gpr[gpr] = value; break;
            case 1: arm.pc = value; break;
            case 2: arm.sp = value; break;
            case 3: arm.flags = (uint32_t)value; break;
            case 4: arm.fpsr = (uint32_t)value; break;
            case 5: arm.fpcr = (uint32_t)value; break;
            default: return 1; /* writes to the architectural zero register */
        }
        return target_set_registers(s, &arm) == XXDEBUGSCRIPT_OK;
    }
    if (mode == XXDEBUGSCRIPT_MODE_M68K) {
        if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
        kind = m68k_reg_slot(name);
        if (kind < 0) return 0;
        value = (uint32_t)value;
        if (kind == 32) { r.pc = r.ip = value; }
        else if (kind == 33) { r.flags = value; }
        else if (kind == 34) { r.flags = (r.flags & ~UINT64_C(0xff)) | (value & 0xffu); }
        else {
            r.gpr[kind] = value;
            if (kind == 15) r.sp = value;
        }
        return target_set_registers(s, &r) == XXDEBUGSCRIPT_OK;
    }
    if (target_get_registers(s, &r) != XXDEBUGSCRIPT_OK) return 0;
    kind = reg_slot(name, &gpr);
    if (kind == 1) {
        r.ip += (int64_t)value - (int64_t)r.pc;
        r.pc = value;
    } else if (kind == 2) r.flags = value;
    else if (kind == 3) {
        if (r.mode != XXDEBUGSCRIPT_MODE_X86_16 || value > UINT16_MAX) return 0;
        r.segments[gpr] = (uint16_t)value;
        if (gpr == 1) r.pc = (value << 4) + r.ip;
    } else if (kind == 4) {
        r.pc += (int64_t)value - (int64_t)r.ip;
        r.ip = value;
    } else if (kind == 0) {
        r.gpr[gpr] = value;
        if (gpr == 4) r.sp = value;
    } else return 0;
    return target_set_registers(s, &r) == XXDEBUGSCRIPT_OK;
}

/* ------------------------------------------------------------ dumps  */

static int dump_add(xxdebug_script *s, uint8_t *data, size_t size, int is_pe, uint64_t base)
{
    DumpEntry *e;
    if (s->dump_count == s->dump_cap) {
        int n;
        DumpEntry *entries;
        if (s->dump_cap == INT_MAX) {
            free(data);
            return -1;
        }
        n = s->dump_cap > INT_MAX / 2 ? INT_MAX : s->dump_cap ? s->dump_cap * 2 : 8;
        if ((size_t)n > SIZE_MAX / sizeof(*entries)) {
            free(data);
            return -1;
        }
        entries = (DumpEntry *)realloc(s->dumps, (size_t)n * sizeof(*entries));
        if (!entries) {
            free(data);
            return -1;
        }
        s->dumps = entries;
        s->dump_cap = n;
    }
    e = &s->dumps[s->dump_count];
    e->data = data;
    e->size = size;
    e->is_pe = is_pe;
    e->base = base;
    return s->dump_count++;
}

static DumpEntry *dump_of(xxdebug_script *s, JSCtx *c, JSVal self)
{
    JSVal h = js_get(c, self, "_h");
    double value = h.tag == JT_NUM ? h.u.n : -1.0;
    int i;
    int valid = h.tag == JT_NUM && isfinite(value) && value >= 0.0 && value < (double)s->dump_count && floor(value) == value;
    js_release(c, h);
    if (!valid) return NULL;
    i = (int)value;
    return &s->dumps[i];
}

/* ------------------------------------------------------------ PE rebuild  */

typedef struct {
    char name[128];
    int is_crt;
    int is_ordinal;
    uint16_t ordinal;
} RebFunc;
typedef struct {
    uint32_t iat_rva;
    int first, count;
    char module[48];
    uint32_t ilt_rva, name_rva;
    uint32_t module_handle_rva, unload_rva;
} RebMod;
typedef struct {
    size_t slots;
    size_t modules;
    unsigned thunk_hops;
} RebImportLimits;

static int import_limit_error(xxdebug_script *s, const char *option, size_t limit, const char *module, uint32_t rva)
{
    js_throw(s->js, "%s=%llu exceeded at module %s, IAT/descriptor RVA 0x%x", option, (unsigned long long)limit,
             module && *module ? module : "<unknown>", (unsigned)rva);
    return 0;
}

static int import_allocation_error(xxdebug_script *s, const char *module, uint32_t rva)
{
    js_throw(s->js, "out of memory growing PE imports at module %s, IAT/descriptor RVA 0x%x", module && *module ? module : "<unknown>", (unsigned)rva);
    return 0;
}

static int reb_delay_rva(uint32_t value, int rva_mode, uint64_t base, uint32_t *out)
{
    if (!value) {
        *out = 0;
        return 1;
    }
    if (rva_mode) {
        *out = value;
        return 1;
    }
    if (base > UINT32_MAX || value < (uint32_t)base) return 0;
    *out = value - (uint32_t)base;
    return 1;
}

/* Each recognized pointer may start a separate descriptor run. The import
 * budget therefore also bounds the number of runs, even when just two DLLs
 * alternate or the same IAT appears in several separate mapped arrays. */
/* True when an address is already covered by a collected IAT run. Discovery
 * must not re-add those slots when a restored directory supplied them. */
static int reb_address_in_run(const RebMod *mods, int mod_count, uint32_t address, uint32_t stride)
{
    int m;
    for (m = 0; m < mod_count; ++m) {
        uint64_t start = mods[m].iat_rva;
        uint64_t end = start + (uint64_t)(mods[m].count > 0 ? mods[m].count : 0) * stride;
        if (address >= start && address < end) return 1;
    }
    return 0;
}

static int grow_import_runs(xxdebug_script *s, RebMod **runs, size_t *capacity, size_t needed, size_t limit, const char *module, uint32_t rva)
{
    size_t next;
    RebMod *grown;
    if (needed > limit) return import_limit_error(s, "IMPORT_MODULE_LIMIT", limit, module, rva);
    if (needed <= *capacity) return 1;
    if (needed > SIZE_MAX / sizeof(*grown)) return import_allocation_error(s, module, rva);
    next = *capacity ? *capacity * 2u : 16u;
    if (next < *capacity || next > limit) next = limit;
    if (next < needed) next = needed;
    if (next > SIZE_MAX / sizeof(*grown)) return import_allocation_error(s, module, rva);
    grown = (RebMod *)realloc(*runs, next * sizeof(*grown));
    if (!grown) return import_allocation_error(s, module, rva);
    *runs = grown;
    *capacity = next;
    return 1;
}

static int grow_import_functions(xxdebug_script *s, RebFunc **functions, size_t *capacity, size_t needed, size_t limit, const char *module, uint32_t rva)
{
    size_t next;
    RebFunc *grown;
    if (needed > limit) return import_limit_error(s, "IMPORT_SLOT_LIMIT", limit, module, rva);
    if (needed <= *capacity) return 1;
    if (needed > SIZE_MAX / sizeof(*grown)) return import_allocation_error(s, module, rva);
    next = *capacity ? *capacity * 2u : 64u;
    if (next < *capacity || next > limit) next = limit;
    if (next < needed) next = needed;
    if (next > SIZE_MAX / sizeof(*grown)) return import_allocation_error(s, module, rva);
    grown = (RebFunc *)realloc(*functions, next * sizeof(*grown));
    if (!grown) return import_allocation_error(s, module, rva);
    *functions = grown;
    *capacity = next;
    return 1;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static unsigned relocation_width(unsigned type)
{
    return type == 1 || type == 2 ? 2u : type == 3 ? 4u : type == 10 ? 8u : 0u;
}

static int relocation_compare(const void *left, const void *right)
{
    const RelocEntry *a = (const RelocEntry *)left, *b = (const RelocEntry *)right;
    if (a->rva != b->rva) return a->rva < b->rva ? -1 : 1;
    return a->type < b->type ? -1 : a->type != b->type;
}

/* Serialize the complete, explicitly recovered list as standard PE page
 * blocks. Padding uses ABSOLUTE entries; the packer's stub table is replaced. */
static int build_relocations(xxdebug_script *s, size_t image_size, uint8_t **data, uint32_t *size)
{
    size_t i, count = 0, bytes = 0, at = 0;
    uint8_t *buffer;
    *data = NULL;
    *size = 0;
    if (!s->relocations_complete) return 0;
    if (!s->relocation_count) return 1;
    if (s->relocation_count > 1) qsort(s->relocations, s->relocation_count, sizeof(*s->relocations), relocation_compare);
    for (i = 0; i < s->relocation_count; ++i) {
        RelocEntry entry = s->relocations[i];
        unsigned width = relocation_width(entry.type);
        if (!width || entry.rva > image_size || width > image_size - entry.rva) return 0;
        if (count && s->relocations[count - 1].rva == entry.rva) {
            if (s->relocations[count - 1].type != entry.type) return 0;
            continue;
        }
        s->relocations[count++] = entry;
    }
    s->relocation_count = count;
    for (i = 0; i < count;) {
        uint32_t page = s->relocations[i].rva & ~0xfffu;
        size_t first = i;
        while (i < count && (s->relocations[i].rva & ~0xfffu) == page) ++i;
        bytes += 8u + ((i - first + 1u) & ~(size_t)1u) * 2u;
    }
    if (bytes > UINT32_MAX) return 0;
    buffer = (uint8_t *)calloc(1, bytes);
    if (!buffer) return 0;
    for (i = 0; i < count;) {
        uint32_t page = s->relocations[i].rva & ~0xfffu;
        size_t first = i, j, block;
        while (i < count && (s->relocations[i].rva & ~0xfffu) == page) ++i;
        block = 8u + ((i - first + 1u) & ~(size_t)1u) * 2u;
        put32(buffer + at, page);
        put32(buffer + at + 4, (uint32_t)block);
        for (j = first; j < i; ++j) {
            uint16_t value = (uint16_t)((s->relocations[j].type << 12) | (s->relocations[j].rva & 0xfffu));
            buffer[at + 8 + (j - first) * 2] = (uint8_t)value;
            buffer[at + 9 + (j - first) * 2] = (uint8_t)(value >> 8);
        }
        at += block;
    }
    *data = buffer;
    *size = (uint32_t)bytes;
    return 1;
}

/* Is a name one of the C-runtime imports the emulator maps to msvcrt? A
 * lower-case or underscore-led name is the practical signal. */
static int name_is_crt(const char *n)
{
    return n[0] == '_' || (n[0] >= 'a' && n[0] <= 'z');
}

/*
 * Rebuild a loadable PE from the running image with its entry point at oep.
 * Raw section data is taken from memory (packed sections come out unpacked),
 * and - because a dumped packer image has a bound IAT with no matching import
 * descriptors - the import table is reconstructed by scanning the image for
 * runs of pointers the debugger can name, then writing fresh descriptors,
 * import-name tables and hint/name strings into a grown final section.
 */
/* A register-loading tail thunk is accepted only when its final target is
 * an exact qualified export. Copy the borrowed symbol before resolve_symbol:
 * another target operation may invalidate the adapter's returned string. */
static int pe_exact_import_symbol(xxdebug_script *s, uint64_t address, const char *symbol, char *copy, size_t capacity)
{
    const char *separator = strchr(symbol, '!');
    char module[sizeof(((RebMod *)0)->module)];
    size_t length = strlen(symbol), module_length;
    uint64_t resolved = 0;
    if (!address || !separator || separator == symbol || !separator[1] || strchr(separator + 1, '!') || !s->target.ops->resolve_symbol || length >= capacity) return 0;
    module_length = (size_t)(separator - symbol);
    if (module_length >= sizeof(module) || strlen(separator + 1) >= sizeof(((RebFunc *)0)->name)) return 0;
    memcpy(module, symbol, module_length);
    module[module_length] = 0;
    memcpy(copy, symbol, length + 1u);
    return s->target.ops->resolve_symbol(s->target.context, module, copy + module_length + 1u, &resolved) == XXDEBUGSCRIPT_OK && resolved == address;
}

static const char *pe_import_symbol(xxdebug_script *s, uint64_t address, int is64, int follow_x86, unsigned hop_limit, char *exact_symbol, size_t exact_capacity,
                                    uint64_t *terminal, int *limit_exhausted)
{
    uint64_t seen[REB_MAX_IMPORT_THUNK_HOPS];
    unsigned count;
    int require_exact_export = 0;
    if (limit_exhausted) *limit_exhausted = 0;
    if (hop_limit > REB_MAX_IMPORT_THUNK_HOPS) return NULL;
    for (count = 0; count <= hop_limit; ++count) {
        uint8_t code[12], pointer[8];
        uint64_t next, slot;
        size_t got = 0;
        unsigned i;
        const char *symbol = target_symbol_name(s, address);
        if (symbol) {
            if (terminal) *terminal = address;
            if (!require_exact_export) return symbol;
            return pe_exact_import_symbol(s, address, symbol, exact_symbol, exact_capacity) ? exact_symbol : NULL;
        }
        if (!follow_x86) return NULL;
        if (count == hop_limit) {
            if (limit_exhausted) *limit_exhausted = 1;
            return NULL;
        }
        for (i = 0; i < count; ++i)
            if (seen[i] == address) return NULL;
        seen[count] = address;
        if (target_read(s, address, code, 2u, &got) != XXDEBUGSCRIPT_OK || got != 2u) return NULL;
        if (code[0] == 0xe9) {
            if (target_read(s, address + 2u, code + 2, 3u, &got) != XXDEBUGSCRIPT_OK || got != 3u) return NULL;
            next = address + 5u + (int64_t)(int32_t)rd32(code + 1);
        } else if (code[0] == 0xeb) next = address + 2u + (int64_t)(int8_t)code[1];
        else if (code[0] == 0xff && code[1] == 0x25) {
            if (target_read(s, address + 2u, code + 2, 4u, &got) != XXDEBUGSCRIPT_OK || got != 4u) return NULL;
            slot = is64 ? address + 6u + (int64_t)(int32_t)rd32(code + 2) : rd32(code + 2);
            if (target_read(s, slot, pointer, is64 ? 8u : 4u, &got) != XXDEBUGSCRIPT_OK || got != (is64 ? 8u : 4u)) return NULL;
            next = rd32(pointer);
            if (is64) next |= (uint64_t)rd32(pointer + 4) << 32;
        } else if (!is64 && code[0] == 0xb8) {
            /* PE32 Win32 API thunks may load the volatile EAX register and
             * tail-jump through it. Do not infer a PE64 register/ABI profile. */
            if (target_read(s, address + 2u, code + 2, 5u, &got) != XXDEBUGSCRIPT_OK || got != 5u || code[5] != 0xff || code[6] != 0xe0) return NULL;
            next = rd32(code + 1);
            require_exact_export = 1;
        } else if (is64 && code[0] == 0x48 && code[1] == 0xb8) {
            /* AMD64 movabs rax,imm64; jmp rax is the analogous volatile-
             * register tail transfer. Its terminal must be an exact export. */
            if (target_read(s, address, code, sizeof(code), &got) != XXDEBUGSCRIPT_OK || got != sizeof(code) || code[10] != 0xff || code[11] != 0xe0) return NULL;
            next = rd64(code + 2);
            require_exact_export = 1;
        } else return NULL;
        address = is64 ? next : (uint32_t)next;
    }
    return NULL;
}

static int import_compare(const void *left, const void *right)
{
    uint32_t a = ((const ImportEntry *)left)->rva, b = ((const ImportEntry *)right)->rva;
    return a < b ? -1 : a > b;
}

/* The explicit list names only selected slots. Validate each against the
 * final live image and exact modeled export; do not infer imports from data
 * elsewhere in the image. Module/name aliases may legitimately forward to
 * an exact export owned by another DLL. No target memory is written. */
static int explicit_import_runs(xxdebug_script *s, const uint8_t *img, size_t image_size, uint32_t opt, uint32_t header_size, uint32_t section_count,
                                uint32_t file_alignment, int is64, int follow_x86, RebFunc **funcs, size_t *func_capacity, int *func_count, RebMod **mods,
                                size_t *capacity, int *mod_count, const RebImportLimits *limits)
{
    size_t i;
    uint32_t stride = is64 ? 8u : 4u;
    uint32_t sections = opt + rd16(img + opt - 4u);
    if (!s->imports_complete || !s->target.ops->resolve_symbol) return 0;
    if (sections > header_size || section_count > (header_size - sections) / 40u || sections > image_size || section_count > (image_size - sections) / 40u) return 0;
    if (s->import_count > 1u) qsort(s->imports, s->import_count, sizeof(*s->imports), import_compare);
    for (i = 0; i < s->import_count; ++i) {
        const ImportEntry *entry = &s->imports[i];
        uint64_t value, terminal = 0, expected = 0;
        uint32_t j;
        unsigned owners = 0;
        char qualified[sizeof(entry->module) + sizeof(entry->name)];
        char copied[sizeof(qualified)];
        const char *symbol;
        RebMod *run;
        if ((entry->rva & 3u) || entry->rva < header_size || entry->rva > image_size || stride > image_size - entry->rva ||
            (i && entry->rva - s->imports[i - 1u].rva < stride))
            return 0;
        for (j = 0; j < section_count; ++j) {
            const uint8_t *section = img + sections + j * 40u;
            uint32_t va = rd32(section + 12), extent = rd32(section + 8), raw = rd32(section + 16);
            uint64_t serialized_extent;
            if (va > image_size || extent > image_size - va) return 0;
            if (raw > extent) extent = raw;
            if (extent > image_size - va) extent = (uint32_t)(image_size - va);
            serialized_extent = ((uint64_t)extent + file_alignment - 1u) & ~((uint64_t)file_alignment - 1u);
            if (serialized_extent && entry->rva < va + serialized_extent && va < entry->rva + stride) {
                /* Even a partial second mapping makes a selected slot
                 * ambiguous, including new zero-filled raw padding. A slot
                 * must also fit the actual bytes copied, not just padding. */
                if (entry->rva < va || entry->rva - va > extent || stride > extent - (entry->rva - va)) return 0;
                ++owners;
            }
        }
        if (owners != 1u) return 0;
        if (entry->validation == IMPORT_ORIGINAL_METADATA) {
            /* This opt-in selector comes from original metadata independently
             * validated by the script. A protector may have replaced the live
             * slot with custom code, or the slot may not yet be bound. Validate
             * the requested export and its canonical owner, not equivalence of
             * that custom function. The target resolver is a read-only lookup;
             * forwarders may legitimately produce a different canonical owner. */
            if (s->target.ops->resolve_symbol(s->target.context, entry->module, entry->name, &expected) != XXDEBUGSCRIPT_OK || !expected) return 0;
            symbol = target_symbol_name(s, expected);
            if (!symbol || !pe_exact_import_symbol(s, expected, symbol, copied, sizeof(copied))) return 0;
        } else {
            int thunk_limit = 0;
            value = is64 ? rd64(img + entry->rva) : rd32(img + entry->rva);
            symbol = value ? pe_import_symbol(s, value, is64, follow_x86, limits->thunk_hops, qualified, sizeof(qualified), &terminal, &thunk_limit) : NULL;
            if (thunk_limit) return import_limit_error(s, "IMPORT_THUNK_HOP_LIMIT", limits->thunk_hops, entry->module, entry->rva);
            if (!symbol || !pe_exact_import_symbol(s, terminal, symbol, copied, sizeof(copied)) ||
                s->target.ops->resolve_symbol(s->target.context, entry->module, entry->name, &expected) != XXDEBUGSCRIPT_OK || !expected || expected != terminal)
                return 0;
        }
        if (!*mod_count || strcmp((*mods)[*mod_count - 1].module, entry->module) ||
            entry->rva != (*mods)[*mod_count - 1].iat_rva + (uint32_t)(*mods)[*mod_count - 1].count * stride) {
            if (!grow_import_runs(s, mods, capacity, (size_t)*mod_count + 1u, limits->modules, entry->module, entry->rva)) return 0;
            run = &(*mods)[(*mod_count)++];
            memset(run, 0, sizeof(*run));
            run->iat_rva = entry->rva;
            run->first = *func_count;
            memcpy(run->module, entry->module, strlen(entry->module) + 1u);
        } else run = &(*mods)[*mod_count - 1];
        if (!grow_import_functions(s, funcs, func_capacity, (size_t)*func_count + 1u, limits->slots, entry->module, entry->rva)) return 0;
        memset(&(*funcs)[*func_count], 0, sizeof(**funcs));
        memcpy((*funcs)[*func_count].name, entry->name, strlen(entry->name) + 1u);
        if (entry->name[0] == '#') {
            (*funcs)[*func_count].is_ordinal = 1;
            (*funcs)[*func_count].ordinal = (uint16_t)strtoul(entry->name + 1, NULL, 10);
        }
        ++*func_count;
        ++run->count;
    }
    return 1;
}

/* Restore metadata only in the private reconstruction snapshot. The input
 * file is already owned by this script session; never write erased rows back
 * into the guest, fabricate executable flags, or borrow another image's rows. */
static int restore_pe_section_table(xxdebug_script *s, uint8_t *img, size_t img_size, uint64_t base, uint64_t declared_base, uint64_t oep, uint32_t nt, uint32_t opt,
                                    uint32_t nsec, uint32_t soh, int is64, uint8_t *live_table, size_t live_capacity, size_t *live_size)
{
    size_t disk_nt, disk_opt, disk_sections, sections, bytes, i;
    uint16_t optional_size;
    uint64_t cached_base, live_base;
    int entry_covered = 0;
    int live_erased = 1, live_filled = 1;
    const char *error = "RESTORE_SECTION_TABLE input/snapshot geometry mismatch";
    (void)live_table;
    (void)live_capacity;
    *live_size = 0;
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
        fprintf(stderr, "[xxdebugscript] restore input: file=%p size=%llu pe=%d\n", (void *)s->file, (unsigned long long)s->file_size, s->pe.is_pe);
    if (!s->file || s->file_size < 0x40u || !s->pe.is_pe || s->file[0] != 'M' || s->file[1] != 'Z') goto invalid;
    disk_nt = rd32(s->file + 0x3cu);
    if (disk_nt > s->file_size || s->file_size - disk_nt < 24u || memcmp(s->file + disk_nt, "PE\0\0", 4u)) goto invalid;
    disk_opt = disk_nt + 24u;
    optional_size = rd16(s->file + disk_nt + 20u);
    if (optional_size > s->file_size - disk_opt || optional_size < (is64 ? 160u : 144u) || disk_nt != nt || rd16(s->file + disk_nt + 4u) != rd16(img + nt + 4u) ||
        rd16(s->file + disk_nt + 6u) != nsec || optional_size != rd16(img + nt + 20u) || rd16(s->file + disk_opt) != (is64 ? 0x20bu : 0x10bu) ||
        rd32(s->file + disk_opt + 32u) != rd32(img + opt + 32u) || rd32(s->file + disk_opt + 36u) != rd32(img + opt + 36u) ||
        rd32(s->file + disk_opt + 56u) != img_size || rd32(s->file + disk_opt + 60u) != soh) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] restore geometry: disk_nt=%llx nt=%x mach=%x/%x nsec=%u/%u optsz=%u/%u mag=%x soc=%x/%x soid=%x/%x soi=%x/%llx soh=%x/%x\n",
                    (unsigned long long)disk_nt, nt, rd16(s->file + disk_nt + 4u), rd16(img + nt + 4u), rd16(s->file + disk_nt + 6u), nsec, optional_size,
                    rd16(img + nt + 20u), rd16(s->file + disk_opt), rd32(s->file + disk_opt + 32u), rd32(img + opt + 32u), rd32(s->file + disk_opt + 36u),
                    rd32(img + opt + 36u), rd32(s->file + disk_opt + 56u), (unsigned long long)img_size, rd32(s->file + disk_opt + 60u), soh);
        goto invalid;
    }
    cached_base = is64 ? rd64(s->file + disk_opt + 24u) : rd32(s->file + disk_opt + 28u);
    live_base = is64 ? rd64(img + opt + 24u) : rd32(img + opt + 28u);
    if (base != (s->image_base ? s->image_base : s->pe.image_base) || base != cached_base || base != live_base || declared_base != base) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] restore base: base=%llx image=%llx cached=%llx live=%llx declared=%llx\n",
                    (unsigned long long)base, (unsigned long long)(s->image_base ? s->image_base : s->pe.image_base),
                    (unsigned long long)cached_base, (unsigned long long)live_base, (unsigned long long)declared_base);
        goto invalid;
    }
    disk_sections = disk_opt + optional_size;
    sections = (size_t)opt + optional_size;
    bytes = (size_t)nsec * 40u;
    if (disk_sections > s->file_size || bytes > s->file_size - disk_sections || sections > img_size || bytes > img_size - sections || disk_sections > soh ||
        bytes > soh - disk_sections || sections > soh || bytes > soh - sections) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] restore bounds: disk_sections=%llx file=%llu sections=%llx img=%llu bytes=%llu soh=%x\n",
                    (unsigned long long)disk_sections, (unsigned long long)s->file_size, (unsigned long long)sections, (unsigned long long)img_size,
                    (unsigned long long)bytes, soh);
        goto invalid;
    }
    {
        for (i = 0u; i < bytes; ++i) {
            if (img[sections + i] != 0u) live_erased = 0;
            if (img[sections + i] != 0xffu) live_filled = 0;
        }
        if (!live_erased && !live_filled) {
            /* A nonzero table is not evidence of erasure. In particular, do
             * not reinterpret plausible corrupt rows or mixed thunk bytes as
             * permission to borrow the packed file's layout. */
            if (memcmp(img + sections, s->file + disk_sections, bytes) != 0) {
                error = "RESTORE_SECTION_TABLE live table is neither erased nor identical to the input";
                goto invalid;
            }
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] section-table provenance: retained identical live table; nt=%llu sections=%u base=%llx oep=%llx\n",
                        (unsigned long long)nt, nsec, (unsigned long long)base, (unsigned long long)oep);
            return 1;
        }
    }
    for (i = 0u; i < nsec; ++i) {
        const uint8_t *row = s->file + disk_sections + i * 40u;
        uint32_t rva = rd32(row + 12u), vs = rd32(row + 8u), raw = rd32(row + 16u), offset = rd32(row + 20u);
        /* The virtual size bounds the mapped image; raw size is file-aligned
         * and may legitimately extend past SizeOfImage by padding (PESpin
         * 1.33's last section: vs 0x285cc, raw 0x28600). */
        uint32_t amount = vs;
        if (rva > img_size || amount > img_size - rva || (raw && (offset < soh || offset > s->file_size || raw > s->file_size - offset))) {
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] restore row %llu bad: rva=%x vs=%x raw=%x off=%x img=%llu soh=%x file=%llu\n",
                        (unsigned long long)i, rva, vs, raw, offset, (unsigned long long)img_size, soh, (unsigned long long)s->file_size);
            goto invalid;
        }
        if (amount && oep >= base + rva && oep - base - rva < amount) entry_covered = 1;
    }
    if (!entry_covered) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] restore entry %llx not covered\n", (unsigned long long)oep);
        goto invalid;
    }
    /* Erased or uniformly 0xFF-filled rows have no independently provable
     * thunk ownership. Do not carry those bytes into a synthetic code block. */
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
        fprintf(stderr, "[xxdebugscript] section-table provenance: restored %s table; nt=%llu sections=%u base=%llx oep=%llx image=%llx headers=%x\n",
                live_erased ? "zero-erased" : "0xFF-erased", (unsigned long long)nt, nsec, (unsigned long long)base, (unsigned long long)oep,
                (unsigned long long)img_size, soh);
    memcpy(img + sections, s->file + disk_sections, bytes);
    return 1;
invalid:
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) fprintf(stderr, "[xxdebugscript] restore_pe_section_table rejected: %s\n", error);
    js_throw(s->js, "%s", error);
    return 0;
}

/* Resolve an RVA only to bytes that were actually serialized in the final
 * file. A payload may not straddle the header or a section's virtual extent. */
static int reb_pe_file_offset(const uint8_t *file, size_t file_size, uint32_t soh, uint32_t sections, uint32_t section_count, uint32_t rva, uint32_t size,
                              uint32_t *offset)
{
    uint32_t i;
    if (rva < soh && size <= soh - rva && rva <= file_size && size <= file_size - rva) {
        *offset = rva;
        return 1;
    }
    for (i = 0; i < section_count; ++i) {
        const uint8_t *row = file + sections + (size_t)i * 40u;
        uint32_t virtual_size = rd32(row + 8u), virtual_address = rd32(row + 12u), raw = rd32(row + 20u);
        uint32_t delta;
        if (rva < virtual_address) continue;
        delta = rva - virtual_address;
        if (delta > virtual_size || size > virtual_size - delta) continue;
        if (raw <= file_size && delta <= file_size - raw && size <= file_size - raw - delta && raw <= UINT32_MAX - delta) {
            *offset = raw + delta;
            return 1;
        }
    }
    return 0;
}

/* Debug records survive reconstruction only when their complete payload is
 * present in the emitted file. Invalid records make the whole directory
 * unavailable instead of advertising a mixture of repaired and stale links. */
static void reb_pe_debug_directory(uint8_t *file, size_t file_size, uint32_t soh, uint32_t dirbase, uint32_t sections, uint32_t section_count,
                                   size_t input_overlay, size_t output_overlay, size_t overlay_size)
{
    uint32_t debug_rva = rd32(file + dirbase + 48u), debug_size = rd32(file + dirbase + 52u);
    uint32_t directory_offset = 0, count, i;
    if (!debug_rva && !debug_size) return;
    if (!debug_rva || !debug_size || debug_size % 28u || (count = debug_size / 28u) > 4096u ||
        !reb_pe_file_offset(file, file_size, soh, sections, section_count, debug_rva, debug_size, &directory_offset))
        goto invalid;
    for (i = 0; i < count; ++i) {
        uint8_t *record = file + directory_offset + (size_t)i * 28u;
        uint32_t type = rd32(record + 12u), size = rd32(record + 16u), address = rd32(record + 20u), old_pointer = rd32(record + 24u);
        uint32_t payload_offset = 0;
        if (!size) {
            put32(record + 24u, 0);
            continue;
        }
        if (!address || !reb_pe_file_offset(file, file_size, soh, sections, section_count, address, size, &payload_offset)) {
            /* A file-only payload can be retained when its original range is
             * wholly inside an overlay that was appended to this output. */
            if (!address && overlay_size && (size_t)old_pointer >= input_overlay) {
                size_t delta = (size_t)old_pointer - input_overlay;
                if (delta <= overlay_size && size <= overlay_size - delta && output_overlay <= UINT32_MAX && delta <= UINT32_MAX - output_overlay &&
                    output_overlay + delta <= file_size && size <= file_size - output_overlay - delta)
                    payload_offset = (uint32_t)(output_overlay + delta);
            }
            if (!payload_offset) goto invalid;
        }
        /* CodeView is the payload consumed by the PDB association. Other debug
         * types remain opaque, but their serialized ranges are still checked. */
        if (type == 2u && (size < 4u || (memcmp(file + payload_offset, "RSDS", 4u) && memcmp(file + payload_offset, "NB10", 4u)))) goto invalid;
        put32(record + 24u, payload_offset);
    }
    return;
invalid:
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) fprintf(stderr, "[xxdebugscript] stripped invalid or unserialized PE debug directory\n");
    put32(file + dirbase + 48u, 0);
    put32(file + dirbase + 52u, 0);
}

static const char *pe_capture_reason(const xxdebugscript_memory_info *info)
{
    if (info->state == XXDEBUGSCRIPT_MEMORY_FREE) return "free";
    if (info->state == XXDEBUGSCRIPT_MEMORY_RESERVE) return "reserved";
    if (info->state != XXDEBUGSCRIPT_MEMORY_COMMIT) return "uncommitted";
    if (info->protection & XXDEBUGSCRIPT_MEMORY_PAGE_GUARD) return "guard";
    if ((info->protection & 0xffu) == XXDEBUGSCRIPT_MEMORY_PAGE_NOACCESS) return "no-access";
    return "unreadable";
}

static int pe_capture_readable(const xxdebugscript_memory_info *info)
{
    uint32_t protection;
    if (info->state != XXDEBUGSCRIPT_MEMORY_COMMIT || (info->protection & XXDEBUGSCRIPT_MEMORY_PAGE_GUARD)) return 0;
    protection = info->protection & 0xffu;
    return protection == XXDEBUGSCRIPT_MEMORY_PAGE_READONLY || protection == XXDEBUGSCRIPT_MEMORY_PAGE_READWRITE ||
           protection == XXDEBUGSCRIPT_MEMORY_PAGE_WRITECOPY || protection == XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_READ ||
           protection == XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_READWRITE || protection == XXDEBUGSCRIPT_MEMORY_PAGE_EXECUTE_WRITECOPY;
}

/* Return the first required intersection, not merely the containing VM region.
 * PE zero-fill is inferred only outside headers and every declared section;
 * imports and other metadata are covered by their owning section. */
static int pe_capture_required_range(const uint8_t *hdr, size_t hr, uint32_t nt, uint32_t opt, uint32_t nsec, uint32_t soh, size_t img_size,
                                     uint32_t imp_rva, uint32_t imp_size, int header_replaced, size_t start, size_t end, size_t *required_start, size_t *required_end)
{
    uint64_t sections = (uint64_t)opt + rd16(hdr + nt + 20u), table_end = sections + (uint64_t)nsec * 40u;
    uint32_t i;
    if (table_end > hr || table_end > soh) {
        *required_start = start;
        *required_end = end;
        return 1;
    }
    if (!header_replaced && start < soh && end > 0u) {
        *required_start = start;
        *required_end = end < soh ? end : soh;
        return 1;
    }
    if (imp_rva < img_size && imp_size != 0u) {
        uint64_t import_end = (uint64_t)imp_rva + imp_size;
        size_t rs = start > imp_rva ? start : imp_rva;
        size_t re;
        if (import_end > img_size) import_end = img_size;
        re = (uint64_t)end < import_end ? end : (size_t)import_end;
        if (rs < re) {
            *required_start = rs;
            *required_end = re;
            return 1;
        }
    }
    for (i = 0; i < nsec; ++i) {
        const uint8_t *row = hdr + sections + (size_t)i * 40u;
        uint32_t va = rd32(row + 12u), amount = rd32(row + 8u), raw = rd32(row + 16u);
        uint64_t section_end;
        size_t rs, re;
        if (raw > amount) amount = raw;
        if (va >= img_size || amount == 0u) continue;
        if (amount > img_size - va) amount = (uint32_t)(img_size - va);
        section_end = (uint64_t)va + amount;
        rs = start > va ? start : va;
        re = (uint64_t)end < section_end ? end : (size_t)section_end;
        if (rs < re) {
            *required_start = rs;
            *required_end = re;
            return 1;
        }
    }
    return 0;
}

static int pe_capture_error(xxdebug_script *s, size_t start, size_t end, const char *reason)
{
    js_throw(s->js, "PE capture: required RVA 0x%llx-0x%llx: %s", (unsigned long long)start, (unsigned long long)end, reason);
    return 0;
}

static void pe_capture_header_error(xxdebug_script *s, uint64_t base, size_t got, xxdebugscript_status status)
{
    size_t end = got < 0x40u ? 0x40u : got + 1u;
    if (s->target.ops->abi_version >= 12 && s->target.ops->query_memory != NULL) {
        xxdebugscript_memory_info info;
        memset(&info, 0, sizeof(info));
        if (s->target.ops->query_memory(s->target.context, base + got, &info) == XXDEBUGSCRIPT_OK && !pe_capture_readable(&info)) {
            pe_capture_error(s, got, end, pe_capture_reason(&info));
            return;
        }
    }
    js_throw(s->js, "PE capture: required header RVA 0x%llx-0x%llx: read failed with status %d", (unsigned long long)got,
             (unsigned long long)end, (int)status);
}

static int pe_capture_dense(xxdebug_script *s, uint64_t base, uint8_t *img, size_t img_size)
{
    size_t got = 0;
    xxdebugscript_status status = target_read(s, base, img, img_size, &got);
    if (status == XXDEBUGSCRIPT_OK && got == img_size) return 1;
    if (got > img_size) got = 0;
    js_throw(s->js, "PE capture: strict whole-image read failed at RVA 0x%llx-0x%llx (status %d, 0x%llx bytes read)",
             (unsigned long long)got, (unsigned long long)img_size, (int)status, (unsigned long long)got);
    return 0;
}

static int pe_capture_image(xxdebug_script *s, uint64_t base, uint8_t *img, size_t img_size, const uint8_t *hdr, size_t hr, uint32_t nt,
                            uint32_t opt, uint32_t nsec, uint32_t soh, uint32_t imp_rva, uint32_t imp_size, int header_replaced)
{
    size_t cursor = 0;
    if (s->target.ops->abi_version < 12 || s->target.ops->query_memory == NULL) return pe_capture_dense(s, base, img, img_size);
    while (cursor < img_size) {
        xxdebugscript_memory_info info;
        xxdebugscript_status status;
        uint64_t address = base + cursor, region_end;
        size_t end;
        memset(&info, 0, sizeof(info));
        status = s->target.ops->query_memory(s->target.context, address, &info);
        if (status == XXDEBUGSCRIPT_E_UNSUPPORTED && cursor == 0u) return pe_capture_dense(s, base, img, img_size);
        if (status != XXDEBUGSCRIPT_OK) return pe_capture_error(s, cursor, img_size, "memory-map query failed");
        if (info.base > address || info.size == 0u || info.base > UINT64_MAX - info.size || info.base + info.size <= address)
            return pe_capture_error(s, cursor, cursor + 1u, "invalid memory-map response");
        region_end = info.base + info.size - base;
        end = region_end > img_size ? img_size : (size_t)region_end;
        if (end <= cursor) return pe_capture_error(s, cursor, cursor + 1u, "empty memory-map intersection");
        if (!pe_capture_readable(&info)) {
            size_t required_start, required_end;
            const char *reason = pe_capture_reason(&info);
            if (pe_capture_required_range(hdr, hr, nt, opt, nsec, soh, img_size, imp_rva, imp_size, header_replaced, cursor, end, &required_start, &required_end))
                return pe_capture_error(s, required_start, required_end, reason);
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] PE capture RVA 0x%llx-0x%llx: %s; zero-filled outside headers/sections\n",
                        (unsigned long long)cursor, (unsigned long long)end, reason);
            cursor = end;
            continue;
        }
        while (cursor < end) {
            size_t amount = 0x1000u - (size_t)((base + cursor) & 0xfffu), got = 0;
            size_t required_start, required_end;
            if (amount > end - cursor) amount = end - cursor;
            status = target_read(s, base + cursor, img + cursor, amount, &got);
            if (got > amount) return pe_capture_error(s, cursor, cursor + amount, "adapter returned an oversized read");
            if (got != 0u) {
                cursor += got;
                continue;
            }
            if (pe_capture_required_range(hdr, hr, nt, opt, nsec, soh, img_size, imp_rva, imp_size, header_replaced, cursor, cursor + amount, &required_start,
                                          &required_end))
                return pe_capture_error(s, required_start, required_end, status == XXDEBUGSCRIPT_OK ? "partial read" : "read access failed");
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] PE capture RVA 0x%llx-0x%llx: read failed; zero-filled outside headers/sections\n",
                        (unsigned long long)cursor, (unsigned long long)(cursor + amount));
            cursor += amount;
        }
    }
    return 1;
}

#include "xxdebugscript_pe_load_config.inc"
#include "xxdebugscript_pe_exception.inc"

/* A trimmed optional header (Kkrunchy writes 0x88 bytes: five directories)
 * leaves the section table where a complete directory table is expected.
 * Move the table after a full 16-directory optional header so later directory
 * reads and writes never overlap it. */
static int reb_pe_expand_optional_header(uint8_t *hdr, size_t *header_size, uint32_t nt, uint32_t opt,
                                         uint32_t *headers_size, uint32_t nsec, int is64, uint32_t file_align,
                                         int *changed)
{
    uint16_t old_size = rd16(hdr + nt + 20u);
    uint32_t fixed = is64 ? 112u : 96u, wanted = fixed + 16u * 8u;
    uint32_t old_sections, new_sections, table_bytes, new_end;
    *changed = 0;
    if (old_size >= wanted) return 1;
    if (old_size < fixed || !nsec || nsec > 96u) return 0;
    old_sections = opt + old_size;
    new_sections = opt + wanted;
    table_bytes = nsec * 40u;
    if ((uint64_t)new_sections + table_bytes > *header_size) return 0;
    new_end = new_sections + table_bytes;
    memmove(hdr + new_sections, hdr + old_sections, table_bytes);
    memset(hdr + old_sections, 0, new_sections - old_sections);
    hdr[nt + 20u] = (uint8_t)wanted;
    hdr[nt + 21u] = (uint8_t)(wanted >> 8);
    put32(hdr + opt + (is64 ? 108u : 92u), 16u);
    if (new_end > *headers_size) {
        uint64_t grown = ((uint64_t)new_end + file_align - 1u) / file_align * file_align;
        if (grown > UINT32_MAX) return 0;
        *headers_size = (uint32_t)grown;
        put32(hdr + opt + 60u, *headers_size);
    }
    if (new_end > *header_size) *header_size = new_end;
    *changed = 1;
    return 1;
}

static uint8_t *rebuild_pe(xxdebug_script *s, uint64_t oep, uint64_t requested_base, uint64_t output_base, size_t *out)
{
    uint64_t base = requested_base ? requested_base : s->image_base ? s->image_base : s->pe.image_base;
    uint64_t declared_base = output_base ? output_base : base;
    uint8_t *img = NULL, *file = NULL;
    size_t img_size, overlay_offset = 0, overlay_size = 0;
    uint32_t nt, opt, soh, falign, salign, soi, dirbase, imp_rva, imp_size;
    uint32_t nsec, i, entry_rva, pstride;
    int is64, is_wince, add_relocs, add_overlay, no_entry, restore_sections, allow_header_change, header_from_file;
    int64_t overlay_skip = 0, overlay_limit = -1;
    int64_t import_slot_option = REB_DEFAULT_IMPORT_SLOTS, import_module_option = REB_DEFAULT_IMPORT_MODULES;
    int64_t import_thunk_option = REB_DEFAULT_IMPORT_THUNK_HOPS;
    RebImportLimits import_limits;
    int overlay_selected;
    int header_replaced = 0;
    RebFunc *funcs = NULL;
    size_t func_capacity = 0;
    int func_count = 0;
    RebMod *mods = NULL;
    size_t mod_capacity = 0;
    int mod_count = 0;
    RebFunc *delay_funcs = NULL;
    size_t delay_func_capacity = 0;
    RebMod *delay_mods = NULL;
    size_t delay_capacity = 0;
    int delay_func_count = 0, delay_mod_count = 0;
    uint32_t delay_desc_rva = 0, delay_dir_size = 0;
    uint32_t *name_rva = NULL, *delay_name_rva = NULL;
    uint8_t hdr[0x1000];
    size_t hr = 0;
    uint8_t live_table[96u * 40u];
    size_t live_size = 0;
    uint32_t thunk_dest = 0;
    uint32_t new_rva, cursor, desc_rva;
    uint32_t last_va = 0;
    int last_sec = -1;
    uint32_t reloc_rva = 0, reloc_size = 0, reloc_dest = 0;
    uint8_t *relbuf = NULL; /* the base-relocation blob, if available */
    xxdebugscript_status header_status;

    static const char *reb_stage = "start";
    *out = 0;
#define REB_STAGE(name) (reb_stage = (name))
    REB_STAGE("options");
    if (!option_boolean(s, "ADD_RELOCS", 1, &add_relocs) || !option_boolean(s, "ADD_OVERLAY", 0, &add_overlay) ||
        !option_boolean(s, "RESTORE_SECTION_TABLE", 0, &restore_sections) ||
        !option_boolean(s, "ALLOW_HEADER_CHANGE", 0, &allow_header_change) ||
        !option_boolean(s, "HEADER_FROM_FILE", 1, &header_from_file) ||
        !option_integer(s, "OVERLAY_SKIP", 0, 0, 512 * 1024 * 1024, &overlay_skip) ||
        !option_integer(s, "OVERLAY_LIMIT", -1, -1, 512 * 1024 * 1024, &overlay_limit) ||
        !option_integer(s, "IMPORT_SLOT_LIMIT", REB_DEFAULT_IMPORT_SLOTS, 1, REB_MAX_IMPORT_SLOTS, &import_slot_option) ||
        !option_integer(s, "IMPORT_MODULE_LIMIT", REB_DEFAULT_IMPORT_MODULES, 1, REB_MAX_IMPORT_MODULES, &import_module_option) ||
        !option_integer(s, "IMPORT_THUNK_HOP_LIMIT", REB_DEFAULT_IMPORT_THUNK_HOPS, 1, REB_MAX_IMPORT_THUNK_HOPS, &import_thunk_option))
        goto failure;
    import_limits.slots = (size_t)import_slot_option;
    import_limits.modules = (size_t)import_module_option;
    import_limits.thunk_hops = (unsigned)import_thunk_option;
    overlay_selected = overlay_skip != 0 || overlay_limit != -1;
    if (!add_overlay && overlay_selected) {
        js_throw(s->js, "OVERLAY_SKIP/OVERLAY_LIMIT require ADD_OVERLAY=true");
        goto failure;
    }
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
        fprintf(stderr, "[xxdebugscript] rebuild options relocs=%d overlay=%d skip=%lld limit=%lld restore=%d hdrchange=%d\n", add_relocs, add_overlay,
                (long long)overlay_skip, (long long)overlay_limit, restore_sections, allow_header_change);
    REB_STAGE("overlay");
    if (add_overlay) {
        size_t disk_nt, disk_opt, disk_sections, headers_end;
        uint16_t disk_opt_size, disk_count;
        int overlay_valid = 1;
        /* An overlay belongs to the input file, not its mapped image. Check
         * every source raw range before treating the remaining tail as data.
         * Packed images may carry deliberately inconsistent raw ranges; the
         * overlay is optional, so drop it instead of failing the dump. */
        if (!s->file || s->file_size < 0x40 || !s->pe.is_pe) overlay_valid = 0;
        else {
            disk_nt = rd32(s->file + 0x3c);
            if (disk_nt > s->file_size || s->file_size - disk_nt < 24u || memcmp(s->file + disk_nt, "PE\0\0", 4)) overlay_valid = 0;
        }
        if (overlay_valid) {
            disk_opt = disk_nt + 24u;
            disk_opt_size = rd16(s->file + disk_nt + 20);
            disk_count = rd16(s->file + disk_nt + 6);
            disk_sections = disk_opt + disk_opt_size;
            if (disk_opt_size < 64u || disk_opt_size > s->file_size - disk_opt || !disk_count || disk_count > 96u ||
                disk_count > (s->file_size - disk_sections) / 40u || disk_sections > s->file_size)
                overlay_valid = 0;
            else {
                headers_end = rd32(s->file + disk_opt + 60);
                if (headers_end < disk_sections + (size_t)disk_count * 40u || headers_end > s->file_size) overlay_valid = 0;
                else {
                    overlay_offset = headers_end;
                    for (i = 0; i < disk_count; ++i) {
                        const uint8_t *sh = s->file + disk_sections + (size_t)i * 40u;
                        size_t raw = rd32(sh + 20), raw_size = rd32(sh + 16);
                        if (!raw_size) continue;
                        if (raw < headers_end || raw > s->file_size || raw_size > s->file_size - raw) { overlay_valid = 0; break; }
                        if (raw + raw_size > overlay_offset) overlay_offset = raw + raw_size;
                    }
                }
            }
        }
        if (!overlay_valid) {
            if (overlay_selected) {
                js_throw(s->js, "cannot select an overlay from malformed or missing PE raw ranges");
                goto failure;
            }
            overlay_size = 0;
        } else {
            size_t available = s->file_size - overlay_offset;
            if ((uint64_t)overlay_skip > available || (overlay_limit >= 0 && (uint64_t)overlay_limit > available - (size_t)overlay_skip)) {
                js_throw(s->js, "requested overlay range exceeds the input trailing data");
                goto failure;
            }
            if (overlay_selected) {
                overlay_offset += (size_t)overlay_skip;
                overlay_size = overlay_limit < 0 ? available - (size_t)overlay_skip : (size_t)overlay_limit;
            } else {
                overlay_size = available;
                if (overlay_size > 512u * 1024u * 1024u) overlay_size = 0;
            }
        }
    }

    REB_STAGE("headers");
    /* headers */
    header_status = target_read(s, base, hdr, sizeof(hdr), &hr);
    if (header_status != XXDEBUGSCRIPT_OK || hr < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z' ||
        rd32(hdr + 0x3c) > hr || hr - rd32(hdr + 0x3c) < 24u || memcmp(hdr + rd32(hdr + 0x3c), "PE\0\0", 4)) {
        /* Anti-dump packers can erase the live DOS/NT header entirely. With
         * HEADER_FROM_FILE the input file's header supplies the geometry and
         * the section table; the live code/data sections remain the dump. */
        size_t file_header = s->file_size < sizeof(hdr) ? s->file_size : sizeof(hdr);
        uint32_t file_nt;
        if ((header_status != XXDEBUGSCRIPT_OK || hr < 0x40u) &&
            (!header_from_file || !s->file || file_header < 0x40u || s->file[0] != 'M' || s->file[1] != 'Z')) {
            pe_capture_header_error(s, base, hr, header_status);
            goto failure;
        }
        if (!header_from_file || !s->file || file_header < 0x40u || s->file[0] != 'M' || s->file[1] != 'Z') goto failure;
        file_nt = rd32(s->file + 0x3c);
        if (file_nt > file_header || file_header - file_nt < 24u || memcmp(s->file + file_nt, "PE\0\0", 4)) goto failure;
        memcpy(hdr, s->file, file_header);
        hr = file_header;
        header_replaced = 1;
    }
    nt = rd32(hdr + 0x3c);
    opt = nt + 24;
    if (opt > hr || hr - opt < 64u || (rd16(hdr + opt) != 0x10b && rd16(hdr + opt) != 0x20b)) goto failure;
    is64 = rd16(hdr + opt) == 0x20b;
    /* kkrunchy trims SizeOfOptionalHeader to 0x88 (the data directories it
     * keeps). Windows locates the section table from the declared size, so
     * only require the fixed fields up to NumberOfRvaAndSizes. */
    if (hr - opt < (is64 ? 160u : 144u) || rd16(hdr + nt + 20) < (is64 ? 0x70u : 0x60u)) goto failure;
    is_wince = !is64 && rd16(hdr + opt + 68) == 9;
    pstride = is64 ? 8u : 4u;
    no_entry = oep == 0u && (rd16(hdr + nt + 22) & 0x2000u) && rd32(hdr + opt + 16) == 0u;
    nsec = rd16(hdr + nt + 6);
    soi = rd32(hdr + opt + 56);
    soh = rd32(hdr + opt + 60);
    salign = rd32(hdr + opt + 32);
    falign = rd32(hdr + opt + 36);
    if (falign == 0) falign = 0x200;
    if (salign == 0) salign = 0x1000;
    if ((falign & (falign - 1)) || falign > 0x10000u || (salign & (salign - 1)) || salign > 0x1000000u) goto failure;
    /* Anti-dump protectors keep a recognizable NT header but corrupt its
     * geometry: tElock 0.80/0.90 set NumberOfSections to 0xFFFF while the
     * entry, SizeOfImage and SizeOfHeaders still describe the mapped image.
     * Use the input file's header in that case; the dump entry is written back
     * below, and RESTORE_SECTION_TABLE keeps the table authoritative. */
    if (header_from_file && !header_replaced && s->file && s->file_size >= 0x40u && s->file[0] == 'M' && s->file[1] == 'Z' &&
        (nsec == 0u || nsec > 96u || soi == 0u || soh == 0u || soh > soi ||
         (uint64_t)opt + rd16(hdr + nt + 20) + (uint64_t)nsec * 40u > soh)) {
        size_t file_header = s->file_size < sizeof(hdr) ? s->file_size : sizeof(hdr);
        uint32_t file_nt = rd32(s->file + 0x3c);
        if (file_nt <= file_header && file_header - file_nt >= 24u && !memcmp(s->file + file_nt, "PE\0\0", 4) &&
            rd16(s->file + file_nt + 6) > 0u && rd16(s->file + file_nt + 6) <= 96u) {
            memcpy(hdr, s->file, file_header);
            hr = file_header;
            header_replaced = 1;
            nt = rd32(hdr + 0x3c);
            opt = nt + 24;
            if (opt > hr || hr - opt < 64u) goto failure;
            is64 = rd16(hdr + opt) == 0x20b;
            is_wince = !is64 && rd16(hdr + opt + 68) == 9;
            pstride = is64 ? 8u : 4u;
            no_entry = oep == 0u && (rd16(hdr + nt + 22) & 0x2000u) && rd32(hdr + opt + 16) == 0u;
            nsec = rd16(hdr + nt + 6);
            soi = rd32(hdr + opt + 56);
            soh = rd32(hdr + opt + 60);
            salign = rd32(hdr + opt + 32);
            falign = rd32(hdr + opt + 36);
            if (falign == 0) falign = 0x200;
            if (salign == 0) salign = 0x1000;
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] degenerate live geometry, using the file header\n");
        }
    }
    /* UPX 0.72 TCC images retain a complete four-row section table even when
     * SizeOfHeaders ends in the middle of its last row. The rebuilt file can
     * give that table a properly aligned home; subsequent section emission
     * assigns fresh raw offsets, so no packed raw-data overlap is preserved. */
    if (header_replaced && nsec > 0u && nsec <= 96u) {
        uint64_t table_end = (uint64_t)opt + rd16(hdr + nt + 20) + (uint64_t)nsec * 40u;
        if (table_end > soh && table_end <= hr && table_end <= soi) {
            uint64_t grown_headers = (table_end + falign - 1u) / falign * falign;
            if (grown_headers > soi || grown_headers > UINT32_MAX) goto failure;
            soh = (uint32_t)grown_headers;
            put32(hdr + opt + 60, soh);
        }
    }
    /* Some protectors (Private EXE Protector) restore/generate code beyond the
     * declared SizeOfImage and execute it there. Grow the dump window so the
     * OEP is inside the image; the last section is grown below to cover it. */
    if (oep >= base && oep - base >= soi) {
        uint64_t needed = oep - base + 1u;
        if (needed <= UINT64_C(64) * 1024u * 1024u) {
            uint64_t grown = (needed + salign - 1u) / salign * salign;
            if (grown < UINT64_C(64) * 1024u * 1024u * 2u) soi = (uint32_t)grown;
        }
    }
    {
        int expanded = 0;
        if (!reb_pe_expand_optional_header(hdr, &hr, nt, opt, &soh, nsec, is64, falign, &expanded)) goto failure;
        if (expanded) header_replaced = 1;
    }
    dirbase = opt + (is64 ? 112u : 96u);
    imp_rva = rd32(hdr + dirbase + 8);
    imp_size = rd32(hdr + dirbase + 12);
    if (soi == 0 || soi > 256u * 1024u * 1024u || !nsec || nsec > 96 || soh > soi || (uint64_t)opt + rd16(hdr + nt + 20) + (uint64_t)nsec * 40 > soh ||
        (!no_entry && (oep < base || oep - base >= soi)) || (!is64 && (base > UINT32_MAX || declared_base > UINT32_MAX || soi > UINT64_C(0x100000000) - declared_base)) ||
        declared_base > UINT64_MAX - soi)
        goto failure;
    img_size = soi;
    img = (uint8_t *)malloc(img_size);
    if (!img) goto failure;
    memset(img, 0, img_size);
    if (!pe_capture_image(s, base, img, img_size, hdr, hr, nt, opt, nsec, soh, imp_rva, imp_size, header_replaced)) goto failure;
    REB_STAGE("image");
    if (header_replaced) {
        size_t header_copy = hr < img_size ? hr : img_size;
        memcpy(img, hdr, header_copy);
    }
    /* The table geometry above belongs to the initial bounded header read.
     * Reject a changing/inconsistent adapter snapshot before interpreting
     * any offsets from the complete image. Bytes outside the image are not
     * compared even if the initial header read covered a larger mapping. */
    /* Self-restoring packers rewrite the PE header while unpacking (PESpin
     * overwrites its section table with 0xFF bytes as an anti-dump measure).
     * The stability check catches a changing adapter snapshot; with
     * ALLOW_HEADER_CHANGE the caller certifies that the change is expected and
     * RESTORE_SECTION_TABLE can put the on-disk table back. */
    if (!allow_header_change && memcmp(img, hdr, hr < img_size ? hr : img_size) != 0) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) fprintf(stderr, "[xxdebugscript] header bytes changed after image read\n");
        goto failure;
    }
    if (restore_sections && !restore_pe_section_table(s, img, img_size, base, declared_base, oep, nt, opt, nsec, soh, is64, live_table, sizeof(live_table), &live_size)) goto failure;

    /* Packed headers can have optional-header padding that is not part of
     * NumberOfRvaAndSizes (WinUpack 0.39 declares 10 directories inside a
     * 0x148-byte optional header). Ignore and clear every directory beyond
     * the declared table before validating load-config or emitting output. */
    {
        uint32_t declared_directories = rd32(img + dirbase - 4u);
        if (declared_directories > 16u) declared_directories = 16u;
        for (i = declared_directories; i < 16u; ++i) {
            put32(img + dirbase + i * 8u, 0u);
            put32(img + dirbase + i * 8u + 4u, 0u);
        }
        put32(img + dirbase - 4u, 16u);
        /* Some packed headers overlay code/strings on otherwise unused
         * directory slots (WinUpack 0.39). A metadata directory whose RVA or
         * size is outside the image cannot describe the live image; drop it
         * instead of feeding forged values to later metadata validators. */
        for (i = 0u; i < 16u; ++i) {
            uint32_t rva, size;
            if (i == 4u) continue; /* certificate directory uses a file offset */
            rva = rd32(img + dirbase + i * 8u);
            size = rd32(img + dirbase + i * 8u + 4u);
            if (rva || size) {
                if (rva >= soi || size > soi - rva) {
                    put32(img + dirbase + i * 8u, 0u);
                    put32(img + dirbase + i * 8u + 4u, 0u);
                }
            }
        }
    }

    /* Rewriting headers and sections invalidates the Authenticode signature;
     * its directory also contains a file offset that no longer names the
     * original certificate. Overlay bytes may still be preserved verbatim. */
    put32(img + dirbase + 32, 0);
    put32(img + dirbase + 36, 0);

    /* Fresh ordinary imports cannot inherit the packed image's bound-import
     * descriptors, forwarded binding chains or standalone IAT extent. */
    put32(img + dirbase + 88, 0);
    put32(img + dirbase + 92, 0);
    put32(img + dirbase + 96, 0);
    put32(img + dirbase + 100, 0);

    REB_STAGE("relocations");
    if (add_relocs && s->explicit_relocations) {
        if (!build_relocations(s, img_size, &relbuf, &reloc_size)) {
            goto failure;
        }
    } else if (add_relocs) {
        /* Base relocations, if the unpacked image still exposes a valid table
         * (data directory 5). Validate by walking the blocks; keep a private
         * copy since the image buffer is grown (reallocated) below. */
        reloc_rva = rd32(hdr + dirbase + 40);
        reloc_size = rd32(hdr + dirbase + 44);
        if (reloc_rva != 0 && reloc_size >= 8u && (size_t)reloc_rva <= img_size &&
            (size_t)reloc_size <= img_size - (size_t)reloc_rva) {
            uint32_t off = 0;
            int valid = 1;
            while (off < reloc_size) {
                uint32_t block;
                if (reloc_size - off < 8u) {
                    valid = 0;
                    break;
                }
                block = rd32(img + reloc_rva + off + 4);
                /* Check by subtraction: a malicious block can wrap off+block
                 * back to an earlier block and otherwise make this walk loop.
                 * Do not emit a clean prefix of an incomplete directory. */
                if (block < 8u || (block & 3u) || block > reloc_size - off) {
                    valid = 0;
                    break;
                }
                off += block;
            }
            if (valid) {
                relbuf = (uint8_t *)malloc(reloc_size);
                if (relbuf) memcpy(relbuf, img + reloc_rva, reloc_size);
            }
        }
        if (relbuf == NULL) reloc_size = 0;
    }

    REB_STAGE("imports");
    if (s->explicit_imports) {
        if (!explicit_import_runs(s, img, img_size, opt, soh, nsec, falign, is64, rd16(hdr + nt + 4) == 0x14c || rd16(hdr + nt + 4) == 0x8664, &funcs,
                                  &func_capacity, &func_count, &mods, &mod_capacity, &mod_count, &import_limits))
            goto failure;
    } else {
        /* Prefer the import directory the unpacker restored in the live image:
         * its descriptors keep the original IAT RVAs the code calls through,
         * including slots that are still zero at the OEP (MPRESS/MFC apps call
         * such slots during CRT startup). Pointer discovery is the fallback. */
        int live_imports = 0;
        if (imp_rva && imp_size && pstride < img_size && (size_t)imp_rva <= img_size &&
            img_size - (size_t)imp_rva >= 20u) {
            uint64_t descriptor = imp_rva;
            /* The live import directory belongs to the packer when its IAT
             * sits in the section that still holds the packed entry point
             * (MPRESS: .MPRESS2). The restored application imports live in
             * the decompressed first section and are recovered by pointer
             * discovery below. */
            uint32_t stub_va = 0u, stub_end = 0u;
            {
                uint32_t sects2 = opt + rd16(hdr + nt + 20), live_entry = rd32(img + opt + 16), k = 0u;
                for (; k < nsec && k < 96u; ++k) {
                    uint32_t va2 = rd32(img + sects2 + k * 40u + 12u), vs2 = rd32(img + sects2 + k * 40u + 8u), rs2 = rd32(img + sects2 + k * 40u + 16u);
                    uint32_t span2 = vs2 > rs2 ? vs2 : rs2;
                    if (live_entry >= va2 && live_entry - va2 < span2) {
                        stub_va = va2;
                        stub_end = va2 + span2;
                        break;
                    }
                }
            }
            /* A directory whose IAT sits in the packer's stub section used to
             * be rejected here. The directory parse below already classifies
             * loader-only tables as live_imports == 2, so let the contents
             * decide: PECompact 2.78a restores the application IAT into the
             * entry section itself and the old pre-check discarded it. */
            if (live_imports < 0) live_imports = 0;
            else {
            while (descriptor <= img_size && 20u <= img_size - (size_t)descriptor) {
                const uint8_t *descriptor_bytes = img + (size_t)descriptor;
                uint32_t oft = rd32(descriptor_bytes), name_rva = rd32(descriptor_bytes + 12u), ft = rd32(descriptor_bytes + 16u);
                if (!name_rva && !ft) break;
                if (name_rva && (size_t)name_rva < img_size && img_size - (size_t)name_rva > 4u) {
                    const char *module = (const char *)(img + name_rva);
                    size_t module_limit = img_size - (size_t)name_rva;
                    size_t module_length;
                    if (module_limit > 47u) module_limit = 47u;
                    module_length = strnlen(module, module_limit);
                    if (module_length > 4u && module_length < module_limit && module[module_length - 4u] == '.' &&
                        isalpha((unsigned char)module[module_length - 3u])) {
                        uint32_t ilt = oft ? oft : ft, slot = 0u;
                        RebMod *run = NULL;
                        int loader_stub = 1;
                        while (1) {
                            uint64_t thunk_offset = (uint64_t)ilt + (uint64_t)slot * pstride;
                            uint64_t slot_offset = (uint64_t)ft + (uint64_t)slot * pstride;
                            uint32_t slot_rva;
                            uint64_t value;
                            RebFunc *function;
                            if (thunk_offset > img_size || pstride > img_size - (size_t)thunk_offset || slot_offset > img_size || pstride > img_size - (size_t)slot_offset ||
                                slot_offset > UINT32_MAX)
                                break;
                            slot_rva = (uint32_t)slot_offset;
                            value = is64 ? rd64(img + (size_t)thunk_offset) : rd32(img + (size_t)thunk_offset);
                            if (value == 0u) break;
                            if (run == NULL) {
                                if (!grow_import_runs(s, &mods, &mod_capacity, (size_t)mod_count + 1u, import_limits.modules, module, (uint32_t)descriptor)) goto failure;
                                run = &mods[mod_count++];
                                run->iat_rva = ft;
                                run->first = func_count;
                                run->count = 0;
                                snprintf(run->module, sizeof(run->module), "%s", module);
                            }
                            if (!grow_import_functions(s, &funcs, &func_capacity, (size_t)func_count + 1u, import_limits.slots, module, slot_rva)) goto failure;
                            function = &funcs[func_count];
                            memset(function, 0, sizeof(*function));
                            if (value & (is64 ? UINT64_C(0x8000000000000000) : UINT64_C(0x80000000))) {
                                function->is_ordinal = 1;
                                function->ordinal = (uint16_t)(value & 0xffffu);
                                snprintf(function->name, sizeof(function->name), "#%u", (unsigned)function->ordinal);
                            } else {
                                uint32_t name_offset = (uint32_t)(value & UINT64_C(0x7fffffff));
                                size_t function_length;
                                const char *function_name;
                                if ((size_t)name_offset >= img_size || img_size - (size_t)name_offset <= 2u) break;
                                function_name = (const char *)(img + name_offset + 2u);
                                {
                                    size_t function_limit = img_size - ((size_t)name_offset + 2u);
                                    if (function_limit > sizeof(function->name) - 1u)
                                        function_limit = sizeof(function->name) - 1u;
                                    function_length = strnlen(function_name, function_limit);
                                    if (function_length == 0u || function_length >= function_limit) break;
                                }
                                memcpy(function->name, function_name, function_length + 1u);
                            }
                            function->is_crt = name_is_crt(function->name);
                            if (strcmp(function->name, "LoadLibraryA") && strcmp(function->name, "LoadLibraryW") &&
                                strcmp(function->name, "GetProcAddress") && strcmp(function->name, "GetModuleHandleA") &&
                                strcmp(function->name, "GetModuleHandleW") && strcmp(function->name, "VirtualAlloc") &&
                                strcmp(function->name, "VirtualProtect"))
                                loader_stub = 0;
                            ++func_count;
                            ++run->count;
                            ++slot;
                        }
                        if (run != NULL) live_imports = loader_stub ? 2 : 1;
                    }
                }
                descriptor += 20u;
            }
            }
        }
        /* A restored directory with a real application import list is
         * authoritative. Old packers (FSG, ASPack, Petite, PECompact 1.1x)
         * restore only a 0-2 function stub table while the application IAT
         * sits elsewhere in the same section, so discovery still runs for
         * that shape. */
        /* live_imports == 2 means the restored table only loads DLLs (the
         * packer's own loader); the application IAT is elsewhere. */
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] live_imports=%d funcs=%d\n", live_imports, func_count);
        if (live_imports != 1) {
        uint32_t a = salign;
        int in_run = 0;
        while ((size_t)a + pstride <= img_size) {
            uint64_t v;
            if (reb_address_in_run(mods, mod_count, a, pstride)) {
                if (in_run) {
                    ++mod_count;
                    in_run = 0;
                }
                a += pstride;
                continue;
            }
            v = is64 ? ((uint64_t)rd32(img + a) | ((uint64_t)rd32(img + a + 4) << 32)) : rd32(img + a);
            char exact_symbol[sizeof(mods[0].module) + sizeof(funcs[0].name)];
            const char *n =
                v ? pe_import_symbol(s, v, is64, rd16(hdr + nt + 4) == 0x14c || rd16(hdr + nt + 4) == 0x8664, import_limits.thunk_hops, exact_symbol,
                                     sizeof(exact_symbol), NULL, NULL)
                  : NULL;
            char module[48];
            const char *symbol = n;
            if (n) {
                const char *separator = strchr(n, '!');
                if (separator && separator != n && separator[1] && (size_t)(separator - n) < sizeof(module)) {
                    memcpy(module, n, (size_t)(separator - n));
                    module[separator - n] = '\0';
                    symbol = separator + 1;
                } else snprintf(module, sizeof(module), "%s", is_wince ? "coredll.dll" : name_is_crt(n) ? "msvcrt.dll" : "kernel32.dll");
            }
            /* A restored descriptor can itself name the original IAT.
             * Rebuild every resolved run, including those descriptors. */
            if (n) {
                if (!grow_import_functions(s, &funcs, &func_capacity, (size_t)func_count + 1u, import_limits.slots, module, a)) {
                    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                        fprintf(stderr, "[xxdebugscript] import discovery resource limit at rva=%x\n", (unsigned)a);
                    goto failure;
                }
                if (in_run && strcmp(mods[mod_count].module, module)) {
                    ++mod_count;
                    in_run = 0;
                }
                if (!in_run) {
                    if (!grow_import_runs(s, &mods, &mod_capacity, (size_t)mod_count + 1u, import_limits.modules, module, a)) {
                        goto failure;
                    }
                    mods[mod_count].iat_rva = a;
                    mods[mod_count].first = func_count;
                    mods[mod_count].count = 0;
                    snprintf(mods[mod_count].module, sizeof(mods[mod_count].module), "%s", module);
                    in_run = 1;
                }
                snprintf(funcs[func_count].name, sizeof(funcs[func_count].name), "%s", symbol);
                funcs[func_count].is_crt = name_is_crt(symbol);
                funcs[func_count].is_ordinal = 0;
                if (symbol[0] == '#' && symbol[1]) {
                    char *end;
                    unsigned long ordinal = strtoul(symbol + 1, &end, 10);
                    if (!*end && ordinal <= UINT16_MAX) {
                        funcs[func_count].is_ordinal = 1;
                        funcs[func_count].ordinal = (uint16_t)ordinal;
                    }
                }
                func_count++;
                mods[mod_count].count++;
            } else if (in_run) {
                mod_count++;
                in_run = 0;
            }
            /* PE64 IATs may start on a 4-byte boundary (MPress). Once a
             * pointer is resolved, its next slot is still pointer-sized. */
            a += n ? pstride : 4u;
        }
        if (in_run) mod_count++;
        }
    }

    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) {
        int m;
        fprintf(stderr, "[xxdebugscript] import runs: mods=%d funcs=%d\n", mod_count, func_count);
        for (m = 0; m < mod_count; ++m)
            fprintf(stderr, "[xxdebugscript]   run %d %-20s iat=%x count=%d\n", m, mods[m].module, (unsigned)mods[m].iat_rva, mods[m].count);
    }
    REB_STAGE("delay-imports");
    {
        uint32_t delay_rva = rd32(img + dirbase + 104u), delay_size = rd32(img + dirbase + 108u);
        uint32_t sections_table = opt + rd16(hdr + nt + 20u);
        if (delay_rva || delay_size) {
            uint32_t descriptor = delay_rva;
            if (!delay_rva || delay_size < 32u || delay_rva > img_size - 32u || delay_size > img_size - delay_rva) {
                js_throw(s->js, "PE delay imports: invalid directory");
                goto failure;
            }
            while (1) {
                const uint8_t *d;
                uint32_t attrs, name, module_handle, iat, int_rva, bound, unload, timestamp, index;
                int rva_mode;
                size_t module_length;
                uint32_t first_function;
                RebMod *run;
                if (descriptor > img_size - 32u) {
                    js_throw(s->js, "PE delay imports: unterminated descriptor table");
                    goto failure;
                }
                d = img + descriptor;
                attrs = rd32(d); name = rd32(d + 4u); module_handle = rd32(d + 8u);
                iat = rd32(d + 12u); int_rva = rd32(d + 16u); bound = rd32(d + 20u);
                unload = rd32(d + 24u); timestamp = rd32(d + 28u);
                if (!attrs && !name && !module_handle && !iat && !int_rva && !bound && !unload && !timestamp) break;
                if (attrs & ~1u) {
                    js_throw(s->js, "PE delay imports: unsupported descriptor attributes 0x%x", attrs);
                    goto failure;
                }
                rva_mode = (attrs & 1u) != 0;
                if (!reb_delay_rva(name, rva_mode, base, &name) || !reb_delay_rva(module_handle, rva_mode, base, &module_handle) ||
                    !reb_delay_rva(iat, rva_mode, base, &iat) || !reb_delay_rva(int_rva, rva_mode, base, &int_rva) ||
                    !reb_delay_rva(unload, rva_mode, base, &unload)) {
                    js_throw(s->js, "PE delay imports: descriptor address outside image base");
                    goto failure;
                }
                if (!name || !iat || !int_rva) {
                    js_throw(s->js, "PE delay imports: incomplete descriptor");
                    goto failure;
                }
                if (name >= img_size || !memchr(img + name, 0, img_size - name)) {
                    js_throw(s->js, "PE delay imports: module name outside image");
                    goto failure;
                }
                module_length = strnlen((const char *)img + name, img_size - name);
                if (!module_length || module_length >= sizeof(run->module)) {
                    js_throw(s->js, "PE delay imports: invalid module name");
                    goto failure;
                }
                first_function = (uint32_t)delay_func_count;
                for (index = 0u;; ++index) {
                    uint64_t offset = (uint64_t)int_rva + (uint64_t)index * pstride;
                    uint64_t thunk;
                    RebFunc *function;
                    if (offset > img_size - pstride) {
                        js_throw(s->js, "PE delay imports: lookup table outside image");
                        goto failure;
                    }
                    thunk = is64 ? rd64(img + offset) : rd32(img + offset);
                    if (!thunk) break;
                    if (!grow_import_functions(s, &delay_funcs, &delay_func_capacity, (size_t)delay_func_count + 1u,
                                               import_limits.slots, (const char *)img + name, (uint32_t)offset))
                        goto failure;
                    function = &delay_funcs[delay_func_count];
                    memset(function, 0, sizeof(*function));
                    if (thunk & (is64 ? UINT64_C(0x8000000000000000) : UINT64_C(0x80000000))) {
                        uint16_t ordinal = (uint16_t)(thunk & 0xffffu);
                        if (!ordinal) {
                            js_throw(s->js, "PE delay imports: zero ordinal");
                            goto failure;
                        }
                        function->is_ordinal = 1;
                        function->ordinal = ordinal;
                        snprintf(function->name, sizeof(function->name), "#%u", (unsigned)ordinal);
                    } else {
                        uint64_t name_rva = thunk & (is64 ? UINT64_C(0x7fffffffffffffff) : UINT64_C(0x7fffffff));
                        const char *text;
                        size_t length;
                        if (name_rva + 2u >= img_size || !memchr(img + name_rva + 2u, 0, img_size - (name_rva + 2u))) {
                            js_throw(s->js, "PE delay imports: function name outside image");
                            goto failure;
                        }
                        text = (const char *)(img + name_rva + 2u);
                        length = strnlen(text, sizeof(function->name));
                        if (!length || length >= sizeof(function->name)) {
                            js_throw(s->js, "PE delay imports: invalid function name");
                            goto failure;
                        }
                        memcpy(function->name, text, length + 1u);
                        function->is_crt = name_is_crt(function->name);
                    }
                    ++delay_func_count;
                }
                if (delay_func_count == (int)first_function) {
                    js_throw(s->js, "PE delay imports: empty lookup table");
                    goto failure;
                }
                if (!grow_import_runs(s, &delay_mods, &delay_capacity, (size_t)delay_mod_count + 1u,
                                      import_limits.modules, (const char *)img + name, descriptor))
                    goto failure;
                run = &delay_mods[delay_mod_count++];
                memset(run, 0, sizeof(*run));
                run->iat_rva = iat;
                run->first = (int)first_function;
                run->count = delay_func_count - (int)first_function;
                run->module_handle_rva = module_handle;
                run->unload_rva = unload;
                memcpy(run->module, img + name, module_length + 1u);
                if (!reb_lc_section(img, img_size, sections_table, nsec, iat, (uint32_t)run->count * pstride, 0) ||
                    (module_handle && !reb_lc_section(img, img_size, sections_table, nsec, module_handle, pstride, 0)) ||
                    (unload && !reb_lc_section(img, img_size, sections_table, nsec, unload, (uint32_t)run->count * pstride, 0))) {
                    js_throw(s->js, "PE delay imports: IAT, module handle or unload table outside emitted section");
                    goto failure;
                }
                if (bound || timestamp) {
                    /* Bound delay metadata is invalidated by rebuilding; keep
                     * the descriptor but emit cleared binding fields. */
                }
                descriptor += 32u;
            }
            if (!delay_mod_count) {
                js_throw(s->js, "PE delay imports: directory has no descriptors");
                goto failure;
            }
        }
    }

    REB_STAGE("layout");
    /* find the last section (highest VA) to grow for the new import data. */
    {
        uint32_t sects = opt + rd16(hdr + nt + 20);
        for (i = 0; i < nsec && i < 96; i++) {
            uint32_t va = rd32(img + sects + i * 40 + 12);
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            uint32_t raw = rd32(img + sects + i * 40 + 16);
            /* Validate the restored virtual extent independently. Packed
             * headers can retain file-alignment padding outside SizeOfImage;
             * preserve only initialized raw bytes still in the mapped image. */
            if (va > soi || vs > soi - va) {
                goto failure;
            }
            if (raw > soi - va) raw = soi - va;
            if (raw > vs) {
                vs = raw;
                put32(img + sects + i * 40 + 8, vs);
            }
            if (va + vs > last_va) {
                last_va = va + vs;
                last_sec = (int)i;
            }
        }
        (void)sects;
    }

    /* lay out the new import blob at the end of the image. */
    new_rva = (img_size + salign - 1) / salign * salign;
    {
        uint32_t need;
        uint8_t *ni;
        int m, f;
        uint32_t sects = opt + rd16(hdr + nt + 20);

        desc_rva = new_rva;
        if (func_count) {
            name_rva = (uint32_t *)malloc((size_t)func_count * sizeof(*name_rva));
            if (!name_rva) {
                import_allocation_error(s, NULL, new_rva);
                goto failure;
            }
        }
        if (delay_func_count) {
            delay_name_rva = (uint32_t *)malloc((size_t)delay_func_count * sizeof(*delay_name_rva));
            if (!delay_name_rva) {
                import_allocation_error(s, NULL, new_rva);
                goto failure;
            }
        }
        cursor = new_rva + (uint32_t)(mod_count + 1) * 20u;
        {
            for (m = 0; m < mod_count; m++) {
                mods[m].ilt_rva = cursor;
                cursor += (uint32_t)(mods[m].count + 1) * pstride;
            }
            for (f = 0; f < func_count; f++) {
                name_rva[f] = cursor;
                cursor += 2u + (uint32_t)strlen(funcs[f].name) + 1u;
                if (cursor & 1u) cursor++;
            }
            for (m = 0; m < mod_count; m++) {
                mods[m].name_rva = cursor;
                cursor += (uint32_t)strlen(mods[m].module) + 1u;
                if (cursor & 1u) cursor++;
            }
            if (delay_mod_count) {
                delay_desc_rva = cursor;
                cursor += (uint32_t)(delay_mod_count + 1) * 32u;
                for (m = 0; m < delay_mod_count; m++) {
                    delay_mods[m].ilt_rva = cursor;
                    cursor += (uint32_t)(delay_mods[m].count + 1) * pstride;
                }
                for (f = 0; f < delay_func_count; f++) {
                    delay_name_rva[f] = cursor;
                    cursor += 2u + (uint32_t)strlen(delay_funcs[f].name) + 1u;
                    if (cursor & 1u) cursor++;
                }
                for (m = 0; m < delay_mod_count; m++) {
                    delay_mods[m].name_rva = cursor;
                    cursor += (uint32_t)strlen(delay_mods[m].module) + 1u;
                    if (cursor & 1u) cursor++;
                }
                /* DataDirectory Size is the descriptor table extent (like the
                 * import directory above), not the trailing ILT/string block. */
                delay_dir_size = (uint32_t)(delay_mod_count + 1) * 32u;
            }
            if (reloc_size) {
                cursor = (cursor + 3u) & ~3u;
                reloc_dest = cursor;
                cursor += reloc_size;
            }
            if (live_size) {
                cursor = (cursor + 3u) & ~3u;
                thunk_dest = cursor;
                cursor += (uint32_t)live_size;
            }
            need = cursor - new_rva;
            if (new_rva > 256u * 1024u * 1024u || need > 16u * 1024u * 1024u) {
                goto failure;
            }
            /* grow the image buffer to hold the new region. */
            {
                uint32_t new_soi = (cursor + salign - 1) / salign * salign;
                if ((!is64 && new_soi > UINT64_C(0x100000000) - declared_base) || declared_base > UINT64_MAX - new_soi) {
                    goto failure;
                }
                uint8_t *bigger = (uint8_t *)realloc(img, new_soi);
                if (!bigger) {
                    goto failure;
                }
                img = bigger;
                memset(img + img_size, 0, new_soi - img_size);
                ni = img;
                /* descriptors */
                for (m = 0; m < mod_count; m++) {
                    uint8_t *d = ni + desc_rva + (uint32_t)m * 20u;
                    put32(d + 0, mods[m].ilt_rva);   /* OriginalFirstThunk */
                    put32(d + 12, mods[m].name_rva); /* Name */
                    put32(d + 16, mods[m].iat_rva);  /* FirstThunk */
                }
                /* ILT entries -> name RVAs */
                for (m = 0; m < mod_count; m++) {
                    uint32_t e = mods[m].ilt_rva;
                    for (f = 0; f < mods[m].count; f++) {
                        RebFunc *function = &funcs[mods[m].first + f];
                        put32(ni + e, function->is_ordinal ? function->ordinal | (is64 ? 0u : 0x80000000u) : name_rva[mods[m].first + f]);
                        if (is64) put32(ni + e + 4, function->is_ordinal ? 0x80000000u : 0u);
                        e += pstride;
                    }
                }
                /* hint/name entries */
                for (f = 0; f < func_count; f++) {
                    uint8_t *e = ni + name_rva[f];
                    e[0] = 0;
                    e[1] = 0;
                    memcpy(e + 2, funcs[f].name, strlen(funcs[f].name) + 1);
                }
                for (m = 0; m < mod_count; m++) memcpy(ni + mods[m].name_rva, mods[m].module, strlen(mods[m].module) + 1);
                if (delay_mod_count) {
                    for (m = 0; m < delay_mod_count; m++) {
                        uint8_t *d = ni + delay_desc_rva + (uint32_t)m * 32u;
                        put32(d + 0, 1u); /* dlattrRva */
                        put32(d + 4, delay_mods[m].name_rva);
                        put32(d + 8, delay_mods[m].module_handle_rva);
                        put32(d + 12, delay_mods[m].iat_rva);
                        put32(d + 16, delay_mods[m].ilt_rva);
                        put32(d + 20, 0);
                        put32(d + 24, delay_mods[m].unload_rva);
                        put32(d + 28, 0);
                    }
                    for (m = 0; m < delay_mod_count; m++) {
                        uint32_t e = delay_mods[m].ilt_rva;
                        for (f = 0; f < delay_mods[m].count; f++) {
                            RebFunc *function = &delay_funcs[delay_mods[m].first + f];
                            put32(ni + e, function->is_ordinal ? function->ordinal | (is64 ? 0u : 0x80000000u) : delay_name_rva[delay_mods[m].first + f]);
                            if (is64) put32(ni + e + 4, function->is_ordinal ? 0x80000000u : 0u);
                            e += pstride;
                        }
                    }
                    for (f = 0; f < delay_func_count; f++) {
                        uint8_t *e = ni + delay_name_rva[f];
                        e[0] = 0;
                        e[1] = 0;
                        memcpy(e + 2, delay_funcs[f].name, strlen(delay_funcs[f].name) + 1);
                    }
                    for (m = 0; m < delay_mod_count; m++) memcpy(ni + delay_mods[m].name_rva, delay_mods[m].module, strlen(delay_mods[m].module) + 1);
                }
                if (live_size) {
                    uint32_t table_rva = (uint32_t)(opt + rd16(hdr + nt + 20));
                    uint32_t rows = rd16(hdr + nt + 6);
                    uint32_t r;
                    uint32_t patch_at[4096];
                    size_t patch_count = 0u, p;
                    if (table_rva + live_size > new_soi) goto failure;
                    memcpy(ni + thunk_dest, live_table, live_size);
                    /* The copied thunks are position-dependent: rebase their
                     * own relative jumps, mapping references that stay inside
                     * the block to the new copy. */
                    {
                        uint32_t o2;
                        for (o2 = 0u; o2 + 5u <= live_size; ++o2) {
                            uint8_t op = ni[thunk_dest + o2];
                            int64_t target, moved;
                            if (op != 0xe8u && op != 0xe9u) continue;
                            target = (int64_t)table_rva + (int64_t)o2 + 5 + (int32_t)rd32(ni + thunk_dest + o2 + 1u);
                            if (target >= (int64_t)table_rva && target < (int64_t)table_rva + (int64_t)live_size)
                                moved = (int64_t)thunk_dest + (target - (int64_t)table_rva);
                            else
                                moved = target;
                            put32(ni + thunk_dest + o2 + 1u, (uint32_t)(uint64_t)(moved - ((int64_t)thunk_dest + (int64_t)o2 + 5)));
                        }
                    }
                    /* Collect call/jump references first: patching during the
                     * byte scan would let rewritten displacement bytes be
                     * parsed as opcodes. */
                    for (r = 0u; r < rows && r < 96u; ++r) {
                        const uint8_t *sr = ni + table_rva + r * 40u;
                        uint32_t va = rd32(sr + 12u), vs = rd32(sr + 8u), raw = rd32(sr + 16u), o;
                        uint32_t amount = vs > raw ? vs : raw;
                        if (va >= new_soi) continue;
                        if (amount > new_soi - va) amount = new_soi - va;
                        for (o = va; o + 5u <= va + amount; ++o) {
                            uint8_t op = ni[o];
                            int64_t target;
                            if (op != 0xe8u && op != 0xe9u) continue;
                            target = (int64_t)o + 5 + (int32_t)rd32(ni + o + 1u);
                            if (target < (int64_t)table_rva || target >= (int64_t)table_rva + (int64_t)live_size) continue;
                            if (patch_count < sizeof(patch_at) / sizeof(patch_at[0])) patch_at[patch_count++] = o;
                        }
                    }
                    for (p = 0u; p < patch_count; ++p) {
                        uint32_t o = patch_at[p];
                        int64_t target = (int64_t)o + 5 + (int32_t)rd32(ni + o + 1u);
                        int64_t moved = (int64_t)thunk_dest + (target - (int64_t)table_rva);
                        put32(ni + o + 1u, (uint32_t)(uint64_t)(moved - ((int64_t)o + 5)));
                    }
                }

                /* patch headers in img: entry, import dir, sizeofimage, and
                 * grow the last section to cover the new region. */
                entry_rva = no_entry ? 0u : (uint32_t)(oep - base);
                put32(img + opt + 16, entry_rva);
                /* Memory already uses the actual load base. Declare that
                 * base so the next loader applies its relocation delta once. */
                if (is64) {
                    put32(img + opt + 24, (uint32_t)declared_base);
                    put32(img + opt + 28, (uint32_t)(declared_base >> 32));
                } else put32(img + opt + 28, (uint32_t)declared_base);
                /* When neither the live directory nor pointer discovery yields
                 * an import, do not keep a stale directory: it points at the
                 * packer's table and the reloaded image would be rejected
                 * ("invalid executable image"). An empty directory is honest
                 * and loadable. */
                put32(img + dirbase + 8, mod_count ? desc_rva : 0u);
                put32(img + dirbase + 12, mod_count ? (uint32_t)(mod_count + 1) * 20u : 0u);
                put32(img + dirbase + 104, delay_mod_count ? delay_desc_rva : 0u);
                put32(img + dirbase + 108, delay_mod_count ? delay_dir_size : 0u);
                put32(img + opt + 56, new_soi);
                /* Base relocations: restore the table when available, else
                 * mark the image as having its relocations stripped. */
                {
                    uint16_t ch = rd16(img + nt + 22);
                    if (reloc_size && relbuf) {
                        memcpy(img + reloc_dest, relbuf, reloc_size);
                        put32(img + dirbase + 40, reloc_dest);
                        put32(img + dirbase + 44, reloc_size);
                        ch &= (uint16_t)~0x0001u; /* not RELOCS_STRIPPED */
                    } else {
                        put32(img + dirbase + 40, 0);
                        put32(img + dirbase + 44, 0);
                        ch |= 0x0001u; /* RELOCS_STRIPPED */
                    }
                    if (!add_relocs) {
                        uint16_t dll = rd16(img + opt + 70) & (uint16_t)~0x0060u;
                        img[opt + 70] = (uint8_t)dll; /* no DYNAMIC_BASE/HIGH_ENTROPY_VA */
                        img[opt + 71] = (uint8_t)(dll >> 8);
                    }
                    img[nt + 22] = (uint8_t)ch;
                    img[nt + 23] = (uint8_t)(ch >> 8);
                }
                if (last_sec >= 0) {
                    uint8_t *sh = img + sects + (uint32_t)last_sec * 40;
                    uint32_t lva = rd32(sh + 12);
                    put32(sh + 8, new_soi - lva); /* VirtualSize */
                }
                img_size = new_soi;
            }
        }
    }

    REB_STAGE("load-config");
    if (!reb_pe_load_config(s, img, soi, nt, opt, dirbase, nsec, base, declared_base)) goto failure;

    REB_STAGE("exception");
    if (!reb_pe_exception(s, img, soi, nt, dirbase, nsec, opt + rd16(img + nt + 20u))) goto failure;

    REB_STAGE("emit");
    /* Packers (MPRESS) clear IMAGE_SCN_MEM_WRITE in the live header after
     * VirtualProtect, but their restored application data still lives in that
     * section. A fresh load of the dump would map it read-only and the app
     * would fault on its first data write. Restore MEM_WRITE when the input
     * section with the same RVA had it. */
    if (s->file && s->pe.is_pe) {
        uint32_t disk_nt = rd32(s->file + 0x3c);
        if ((size_t)disk_nt + 24u + 20u <= s->file_size) {
            uint16_t disk_opt = rd16(s->file + disk_nt + 20), disk_n = rd16(s->file + disk_nt + 6);
            uint32_t disk_sects = disk_nt + 24u + (uint32_t)disk_opt;
            uint32_t sects2 = opt + rd16(hdr + nt + 20), k, j;
            if ((size_t)disk_sects + (size_t)disk_n * 40u <= s->file_size) {
                for (k = 0; k < nsec && k < 96u; ++k) {
                    uint8_t *sh = img + sects2 + (size_t)k * 40u;
                    uint32_t va = rd32(sh + 12u), ch = rd32(sh + 36u);
                    if (ch & 0x80000000u) continue;
                    for (j = 0; j < disk_n && j < 96u; ++j) {
                        const uint8_t *ds = s->file + disk_sects + (size_t)j * 40u;
                        if (rd32(ds + 12u) == va && (rd32(ds + 36u) & 0x80000000u)) {
                            put32(sh + 36u, ch | 0x80000000u);
                            break;
                        }
                    }
                }
            }
        }
    }

    /* emit the file: headers, then each section's raw = its virtual bytes. */
    {
        uint32_t sects = opt + rd16(hdr + nt + 20);
        uint32_t hdr_raw = (soh + falign - 1) / falign * falign;
        uint32_t pos = hdr_raw, cap;
        cap = hdr_raw;
        for (i = 0; i < nsec && i < 96; i++) {
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            uint32_t raw_size;
            if (vs > img_size) {
                goto failure;
            }
            raw_size = (vs + falign - 1) / falign * falign;
            if (cap > 512u * 1024u * 1024u - raw_size) {
                goto failure;
            }
            cap += raw_size;
        }
        if (overlay_size > 512u * 1024u * 1024u - cap) {
            goto failure;
        }
        file = (uint8_t *)calloc(1, (size_t)cap + overlay_size);
        if (!file) {
            goto failure;
        }
        memcpy(file, img, soh);
        for (i = 0; i < nsec && i < 96; i++) {
            uint8_t *sh = file + sects + i * 40;
            uint32_t va = rd32(img + sects + i * 40 + 12);
            uint32_t vs = rd32(img + sects + i * 40 + 8);
            uint32_t rs = (vs + falign - 1) / falign * falign;
            if (vs && (size_t)va + vs <= img_size) memcpy(file + pos, img + va, vs);
            put32(sh + 16, rs);
            put32(sh + 20, pos);
            pos += rs;
        }
        if (overlay_size) memcpy(file + cap, s->file + overlay_offset, overlay_size);
        *out = (size_t)cap + overlay_size;
        reb_pe_debug_directory(file, *out, soh, dirbase, sects, nsec, overlay_offset, cap, overlay_size);

        /* A packed checksum cannot remain authoritative after the headers and
         * sections have been rewritten. Preserve an intentional all-zero
         * checksum profile; otherwise normalize the field only after every
         * output byte, including an optional overlay, is final. */
        if (rd32(file + opt + 64u) != 0u) put32(file + opt + 64u, xx_pe_checksum(file, *out, (size_t)opt + 64u));
    }
    free(img);
    free(relbuf);
    free(mods);
    free(delay_funcs);
    free(delay_mods);
    free(funcs);
    free(name_rva);
    free(delay_name_rva);
    return file;
failure:
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
        fprintf(stderr, "[xxdebugscript] rebuild_pe failed at stage: %s\n", reb_stage);
#undef REB_STAGE
    free(file);
    free(img);
    free(relbuf);
    free(mods);
    free(delay_funcs);
    free(delay_mods);
    free(funcs);
    free(name_rva);
    free(delay_name_rva);
    return NULL;
}

/* ------------------------------------------------------------ ELF rebuild  */

/* Static ET_EXEC images keep their link addresses. Rebuild file offsets
 * from the restored program headers, omitting the unmapped section table.
 * BSS remains p_memsz-p_filesz zero-fill instead of becoming file data. */
typedef struct {
    uint64_t offset, address, filesz, memsz;
    uint32_t flags;
} ElfLoad;

static int read_exact(xxdebug_script *s, uint64_t address, void *buffer, size_t size)
{
    uint8_t *bytes = (uint8_t *)buffer;
    size_t done = 0;
    while (done < size) {
        size_t got = 0, remaining = size - done;
        if (target_read(s, address + done, bytes + done, remaining, &got) != XXDEBUGSCRIPT_OK || !got || got > remaining) return 0;
        done += got;
    }
    return 1;
}

static uint64_t elf_value(const uint8_t *bytes, unsigned width, int big_endian)
{
    uint64_t value = 0;
    unsigned i;
    if (!big_endian) return width == 2 ? rd16(bytes) : width == 4 ? rd32(bytes) : rd64(bytes);
    for (i = 0; i < width; ++i) value = (value << 8) | bytes[i];
    return value;
}

/* ET_DYN rebuild profile: already relocated, before original initialization;
 * no dependencies, TLS, IFUNC, or symbolic relocations. */
typedef struct {
    uint64_t address, offset, value;
} RebElfRelative;
static int reb_elf_file_at(const ElfLoad *loads, unsigned count, uint64_t address, uint64_t size, uint64_t *offset)
{
    unsigned i;
    for (i = 0; i < count; ++i)
        if (address >= loads[i].address && size <= loads[i].filesz && address - loads[i].address <= loads[i].filesz - size) {
            *offset = loads[i].offset + address - loads[i].address;
            return 1;
        }
    return 0;
}
static int reb_elf_memory_at(const ElfLoad *loads, unsigned count, uint64_t address, uint64_t size, int execute)
{
    unsigned i;
    for (i = 0; i < count; ++i)
        if (address >= loads[i].address && size <= loads[i].memsz && address - loads[i].address <= loads[i].memsz - size && (!execute || (loads[i].flags & 1u))) return 1;
    return 0;
}
static int reb_elf_function_at(const ElfLoad *loads, unsigned count, unsigned machine, uint64_t address)
{
    uint64_t code = machine == 40u ? address & ~UINT64_C(1) : address;
    if ((machine == 8u || machine == 183u || (machine == 40u && !(address & 1u))) && (code & 3u)) return 0;
    return reb_elf_memory_at(loads, count, code, 1u, 1);
}
static int reb_elf_relative_order(const void *left, const void *right)
{
    const RebElfRelative *a = left, *b = right;
    if (a->offset != b->offset) return a->offset < b->offset ? -1 : 1;
    return a->address < b->address ? -1 : a->address > b->address ? 1 : 0;
}
static int reb_elf_shared_normalize(xxdebug_script *s, uint8_t *file, size_t file_size, const ElfLoad *loads, unsigned count, uint64_t bias, unsigned width,
                                    unsigned machine, int big_endian, uint64_t dynamic_address, uint64_t dynamic_offset, uint64_t dynamic_size, uint64_t structural_size,
                                    const char **error)
{
    uint64_t value[31] = {0}, seen = 0, hash_offset, sym_offset, str_offset, hash_size, symbols, buckets;
    uint64_t relative_count = 0, rela_count_hint = 0, rel_count_hint = 0, versions = 0, gnu_hash = 0, gnu_offset = 0, gnu_bytes = 0, version_offset = 0;
    uint64_t table_offset[2] = {0}, table_size[2] = {0}, table_address[2] = {0};
    uint64_t maximum = 0, at, i, j, offset;
    unsigned terminated = 0, table;
    uint64_t mips_local = 0, mips_symbols = 0, mips_gotsym = 0, mips_seen = 0, mips_got_offset = 0, mips_got_size = 0, mips_skip = 0;
    RebElfRelative *fixups = NULL;
    const char *failure = "invalid shared ELF dynamic metadata";
#define DYN_FAIL(message)    \
    do {                     \
        failure = (message); \
        goto failed;         \
    } while (0)
#define DYN16(p) ((uint16_t)elf_value((p), 2, big_endian))
#define DYN32(p) ((uint32_t)elf_value((p), 4, big_endian))
    if (!dynamic_size || dynamic_size % (width * 2u) || dynamic_size / (width * 2u) > 4096u || dynamic_offset > file_size || dynamic_size > file_size - dynamic_offset ||
        !reb_elf_file_at(loads, count, dynamic_address, dynamic_size, &offset) || offset != dynamic_offset)
        DYN_FAIL("PT_DYNAMIC is not the declared file-backed mapped table");
    for (at = 0; at < dynamic_size; at += width * 2u) {
        uint64_t tag = elf_value(file + dynamic_offset + at, width, big_endian), v = elf_value(file + dynamic_offset + at + width, width, big_endian);
        if (!tag) {
            terminated = 1;
            break;
        }
        if (tag == 1) DYN_FAIL("shared ELF rebuild does not support dependencies or imports");
        if (tag <= 30) {
            if (seen & (UINT64_C(1) << tag)) DYN_FAIL("duplicate shared ELF dynamic tag");
            seen |= UINT64_C(1) << tag;
            value[tag] = v;
        } else if (tag == 0x6ffffffbu) {
            if (v & 0x08000000u) DYN_FAIL("PIE is not a shared-library rebuild target");
        } else if (tag == 0x6ffffff9u) rela_count_hint = v;
        else if (tag == 0x6ffffffau) rel_count_hint = v;
        else if (tag == 0x6ffffff0u) versions = v;
        else if (tag == 0x6ffffef5u) gnu_hash = v;
        else if (machine == 8u && (tag == 0x7000000au || tag == 0x70000011u || tag == 0x70000013u)) {
            uint64_t bit = tag == 0x7000000au ? 1u : tag == 0x70000011u ? 2u : 4u;
            if (mips_seen & bit) DYN_FAIL("duplicate MIPS GOT metadata");
            mips_seen |= bit;
            if (bit == 1u) mips_local = v;
            else if (bit == 2u) mips_symbols = v;
            else mips_gotsym = v;
        } else if (machine == 8u && tag == 0x70000001u && v != 1u) DYN_FAIL("unsupported MIPS runtime-linker version");
        else if (machine == 8u && tag == 0x70000005u && (v & ~UINT64_C(2))) DYN_FAIL("unsupported MIPS dynamic-linker flags");
        else if (machine == 8u && tag == 0x70000006u && v) DYN_FAIL("prelinked MIPS shared ELF is unsupported");
        else if (machine == 8u && v &&
                 (tag == 0x70000007u || tag == 0x70000008u || tag == 0x70000009u || tag == 0x7000000bu || tag == 0x70000010u || tag == 0x70000016u ||
                  tag == 0x70000032u || tag == 0x70000034u || tag == 0x70000035u || tag == 0x70000036u))
            DYN_FAIL("unsupported MIPS external or auxiliary loader metadata");
        else if ((tag == 0x6ffffefbu || tag == 0x6ffffefcu || tag == 0x7ffffffdu || tag == 0x7fffffffu) && v)
            DYN_FAIL("external shared ELF loader actions are unsupported");
        else if ((tag >= 35 && tag <= 37) || (tag >= 0x6000000fu && tag <= 0x60000012u) || tag == 32 || tag == 33 || tag == 34)
            DYN_FAIL("unsupported packed/TLS/extended shared ELF metadata");
    }
    if (!terminated) DYN_FAIL("unterminated shared ELF dynamic table");
    if (value[2] || value[23]) DYN_FAIL("shared ELF PLT/import relocations are unsupported");
    if (value[21]) DYN_FAIL("runtime dynamic-debug pointers cannot be serialized");
    if (!value[4] || !reb_elf_file_at(loads, count, value[4], 8, &hash_offset)) DYN_FAIL("shared ELF rebuild requires a bounded DT_HASH symbol inventory");
    buckets = DYN32(file + hash_offset);
    symbols = DYN32(file + hash_offset + 4);
    if (!buckets || buckets > 65536u || !symbols || symbols > 65536u) DYN_FAIL("invalid shared ELF hash symbol count");
    hash_size = (2u + buckets + symbols) * 4u;
    if (!reb_elf_file_at(loads, count, value[4], hash_size, &hash_offset)) DYN_FAIL("shared ELF hash table exceeds mapped file data");
    for (i = 0; i < buckets + symbols; ++i)
        if (DYN32(file + hash_offset + 8 + i * 4u) >= symbols) DYN_FAIL("shared ELF hash index exceeds dynamic symbols");
    if (value[11] != (width == 8u ? 24u : 16u) || !value[6] || !value[5] || !value[10] || value[10] > 0x1000000u ||
        !reb_elf_file_at(loads, count, value[6], symbols * value[11], &sym_offset) || !reb_elf_file_at(loads, count, value[5], value[10], &str_offset))
        DYN_FAIL("invalid shared ELF symbol/string table");
    for (i = 0; i < symbols; ++i) {
        const uint8_t *symbol = file + sym_offset + i * value[11];
        uint32_t name = DYN32(symbol);
        unsigned info = symbol[width == 8u ? 4 : 12], section = DYN16(symbol + (width == 8u ? 6 : 14));
        if (name >= value[10] || !memchr(file + str_offset + name, 0, (size_t)(value[10] - name))) DYN_FAIL("invalid shared ELF symbol name");
        if ((info & 15u) == 6u || (info & 15u) == 10u) DYN_FAIL("TLS/IFUNC shared ELF symbols are unsupported");
        if ((!section && name) || (info & 15u) == 5u || section == 0xfff2u) DYN_FAIL("shared ELF imports/common symbols are unsupported");
        if (machine == 8u && (symbol[width == 8u ? 5u : 13u] & 0xc0u)) DYN_FAIL("compressed MIPS symbol encodings are unsupported");
    }
    if (machine == 8u && (value[3] || mips_seen)) {
        uint64_t entries;
        if (!value[3] || (value[3] & (width - 1u)) || mips_seen != 7u || !mips_local || mips_local > 65536u || mips_symbols != symbols || mips_gotsym > mips_symbols)
            DYN_FAIL("invalid MIPS GOT symbol/count metadata");
        entries = mips_local + mips_symbols - mips_gotsym;
        mips_got_size = entries * width;
        if (!reb_elf_file_at(loads, count, value[3], mips_got_size, &mips_got_offset)) DYN_FAIL("MIPS GOT exceeds mapped file data");
        {
            uint64_t marker = width == 8u ? UINT64_C(0x8000000000000000) : UINT64_C(0x80000000);
            uint64_t second = entries > 1u ? elf_value(file + mips_got_offset + width, width, big_endian) : 0u;
            mips_skip = second & marker ? 2u : 1u;
            if (mips_skip == 2u && second != marker) DYN_FAIL("ambiguous MIPS reserved GOT marker or runtime resolver pointer");
        }
        if (mips_local < mips_skip) DYN_FAIL("MIPS GOT does not contain its reserved entries");
    }
    if (versions && !reb_elf_file_at(loads, count, versions, symbols * 2u, &version_offset)) DYN_FAIL("shared ELF symbol versions exceed file data");
    if (gnu_hash) {
        uint64_t n, first, bloom, visits = 0;
        if (!reb_elf_file_at(loads, count, gnu_hash, 16, &gnu_offset)) DYN_FAIL("invalid GNU hash header");
        n = DYN32(file + gnu_offset);
        first = DYN32(file + gnu_offset + 4);
        bloom = DYN32(file + gnu_offset + 8);
        if (!n || n > 65536u || !bloom || bloom > 65536u || first > symbols) DYN_FAIL("invalid GNU hash bounds");
        gnu_bytes = 16 + bloom * width + n * 4u + (symbols - first) * 4u;
        if (!reb_elf_file_at(loads, count, gnu_hash, gnu_bytes, &gnu_offset)) DYN_FAIL("GNU hash exceeds mapped file data");
        for (i = 0; i < n; ++i) {
            uint64_t symbol = DYN32(file + gnu_offset + 16 + bloom * width + i * 4u);
            if (!symbol) continue;
            if (symbol < first || symbol >= symbols) DYN_FAIL("invalid GNU hash bucket");
            for (;; ++symbol) {
                if (symbol >= symbols || ++visits > 0x100000u) DYN_FAIL("unterminated/bounded GNU hash chain");
                if (DYN32(file + gnu_offset + 16 + bloom * width + n * 4u + (symbol - first) * 4u) & 1u) break;
            }
        }
    }
    table_address[0] = value[17];
    table_size[0] = value[18];
    table_address[1] = value[7];
    table_size[1] = value[8];
    for (table = 0; table < 2; ++table) {
        uint64_t entry = width * (table ? 3u : 2u), declared = table ? value[9] : value[19];
        if (!table_size[table]) continue;
        if (!table_address[table] || declared != entry || table_size[table] % entry ||
            !reb_elf_file_at(loads, count, table_address[table], table_size[table], &table_offset[table]))
            DYN_FAIL("invalid shared ELF relative relocation table");
        if (table_size[table] / entry > 0x100000u - maximum) DYN_FAIL("too many shared ELF relocation entries");
        maximum += table_size[table] / entry;
    }
    if ((table_size[0] && table_size[1]) && table_offset[0] < table_offset[1] + table_size[1] && table_offset[1] < table_offset[0] + table_size[0])
        DYN_FAIL("overlapping shared ELF relocation tables");
    if (mips_got_size) {
#define GOT_TOUCHES(start, size) (mips_got_offset < (start) + (size) && (start) < mips_got_offset + mips_got_size)
        if (GOT_TOUCHES(0, structural_size) || GOT_TOUCHES(dynamic_offset, dynamic_size) || GOT_TOUCHES(hash_offset, hash_size) ||
            GOT_TOUCHES(sym_offset, symbols * value[11]) || GOT_TOUCHES(str_offset, value[10]) || (gnu_hash && GOT_TOUCHES(gnu_offset, gnu_bytes)) ||
            (versions && GOT_TOUCHES(version_offset, symbols * 2u)) || (table_size[0] && GOT_TOUCHES(table_offset[0], table_size[0])) ||
            (table_size[1] && GOT_TOUCHES(table_offset[1], table_size[1])))
            DYN_FAIL("MIPS GOT overlaps ELF or dynamic metadata");
#undef GOT_TOUCHES
        if (mips_got_size / width - mips_skip > 0x100000u - maximum) DYN_FAIL("too many MIPS GOT relocation entries");
        maximum += mips_got_size / width - mips_skip;
    }
    if (rel_count_hint > table_size[0] / (width * 2u) || rela_count_hint > table_size[1] / (width * 3u)) DYN_FAIL("invalid relative relocation count tag");
    if (maximum) {
        fixups = calloc((size_t)maximum, sizeof(*fixups));
        if (!fixups) DYN_FAIL("out of memory normalizing shared ELF relocations");
    }
    for (table = 0; table < 2; ++table) {
        uint64_t entry = width * (table ? 3u : 2u);
        for (at = 0; at < table_size[table]; at += entry) {
            const uint8_t *record = file + table_offset[table] + at;
            uint64_t address = elf_value(record, width, big_endian), info = elf_value(record + width, width, big_endian),
                     type = width == 8u ? (uint32_t)info : info & 255u, symbol = width == 8u ? info >> 32 : info >> 8;
            uint64_t relative = machine == 8u ? 3u : machine == 40u ? 23u : machine == 183u ? 1027u : 8u, current, original, expected, target_file;
            uint8_t cell[8];
            if (machine == 8u && width == 8u) {
                /* MIPS n64 r_info is a target-endian symbol word followed
                 * by four fixed byte fields, including on little endian. */
                symbol = DYN32(record + 8u);
                type = record[15u];
                if (record[12u] || record[13u] || (type == 0u ? record[14u] != 0u : type != 3u || record[14u] != 18u))
                    DYN_FAIL("unsupported MIPS64 relocation operation chain");
            }
            if (!type) {
                if (at / entry < (table ? rela_count_hint : rel_count_hint)) DYN_FAIL("relative-count prefix contains NONE");
                continue;
            }
            if (type != relative || symbol) DYN_FAIL("only symbol-zero RELATIVE/NONE shared ELF fixups are supported");
            if (mips_got_size && address < value[3] + mips_got_size && value[3] < address + width) DYN_FAIL("explicit MIPS relocation overlaps implicit GOT fixups");
            if (!reb_elf_memory_at(loads, count, address, width, 0) || address > UINT64_MAX - bias || !read_exact(s, bias + address, cell, width))
                DYN_FAIL("unreadable shared ELF relative relocation target");
            current = elf_value(cell, width, big_endian);
            if (table) {
                original = elf_value(record + width * 2u, width, big_endian);
                expected = bias + original;
                if (width == 4u) expected = (uint32_t)expected;
                if (current != expected) DYN_FAIL("shared ELF RELA target changed after relocation");
            } else {
                original = current - bias;
                if (width == 4u) original = (uint32_t)original;
            }
            if (!reb_elf_file_at(loads, count, address, width, &target_file)) {
                unsigned segment;
                int bss = 0;
                for (segment = 0; segment < count; ++segment)
                    if (loads[segment].memsz >= width && address >= loads[segment].address + loads[segment].filesz && address >= loads[segment].address &&
                        address - loads[segment].address <= loads[segment].memsz - width)
                        bss = 1;
                if (!bss || (!table && original)) DYN_FAIL("relative target crosses file/BSS or has an implicit BSS addend");
                target_file = UINT64_MAX;
            } else {
#define TOUCHES(start, size) (target_file < (start) + (size) && (start) < target_file + width)
                if (TOUCHES(0, structural_size) || TOUCHES(dynamic_offset, dynamic_size) || TOUCHES(hash_offset, hash_size) || TOUCHES(sym_offset, symbols * value[11]) ||
                    TOUCHES(str_offset, value[10]) || (gnu_hash && TOUCHES(gnu_offset, gnu_bytes)) || (versions && TOUCHES(version_offset, symbols * 2u)) ||
                    (table_size[0] && TOUCHES(table_offset[0], table_size[0])) || (table_size[1] && TOUCHES(table_offset[1], table_size[1])))
                    DYN_FAIL("relative relocation targets ELF or dynamic metadata");
#undef TOUCHES
            }
            fixups[relative_count].address = address;
            fixups[relative_count].offset = target_file;
            fixups[relative_count++].value = original;
        }
    }
    for (i = mips_skip; mips_got_size && i < mips_got_size / width; ++i) {
        uint64_t address = value[3] + i * width, target_file = mips_got_offset + i * width;
        uint64_t current = elf_value(file + target_file, width, big_endian), original;
        if (i < mips_local) {
            original = current - bias;
            if (width == 4u) original = (uint32_t)original;
        } else {
            const uint8_t *symbol = file + sym_offset + (mips_gotsym + i - mips_local) * value[11];
            uint64_t symbol_value = elf_value(symbol + (width == 8u ? 8u : 4u), width, big_endian), section = DYN16(symbol + (width == 8u ? 6u : 14u)), expected;
            if (!section || (section >= 0xff00u && section != 0xfff1u) || (section != 0xfff1u && !reb_elf_memory_at(loads, count, symbol_value, 1u, 0)))
                DYN_FAIL("MIPS global GOT requires a defined self-contained symbol");
            expected = section == 0xfff1u ? symbol_value : bias + symbol_value;
            if (width == 4u) expected = (uint32_t)expected;
            if (current != expected) DYN_FAIL("MIPS global GOT cell changed after relocation");
            original = symbol_value;
        }
        fixups[relative_count].address = address;
        fixups[relative_count].offset = target_file;
        fixups[relative_count++].value = original;
    }
    if (relative_count > 1) qsort(fixups, (size_t)relative_count, sizeof(*fixups), reb_elf_relative_order);
    for (i = 0; i < relative_count; ++i) {
        if (i && fixups[i].address == fixups[i - 1].address) DYN_FAIL("duplicate shared ELF relative relocation target");
        if (i && fixups[i].offset == UINT64_MAX && fixups[i - 1].offset == UINT64_MAX && fixups[i].address < fixups[i - 1].address + width)
            DYN_FAIL("overlapping shared ELF BSS relocation targets");
        if (i && fixups[i].offset != UINT64_MAX && fixups[i - 1].offset != UINT64_MAX && fixups[i].offset < fixups[i - 1].offset + width) {
            if (fixups[i].offset != fixups[i - 1].offset || fixups[i].value != fixups[i - 1].value) DYN_FAIL("overlapping shared ELF relative relocation targets");
        }
        if (fixups[i].offset != UINT64_MAX)
            for (j = 0; j < width; ++j) file[fixups[i].offset + j] = (uint8_t)(fixups[i].value >> ((big_endian ? width - 1u - j : j) * 8u));
    }
    for (i = 12; i <= 13; ++i)
        if (value[i] && !reb_elf_function_at(loads, count, machine, value[i]))
            DYN_FAIL("shared ELF init/fini function is outside executable segments or incorrectly aligned");
    for (i = 25; i <= 26; ++i) {
        uint64_t array = value[i], size = value[i + 2], array_offset;
        if (!size) continue;
        if (!array || size % width || size / width > 4096u || !reb_elf_file_at(loads, count, array, size, &array_offset))
            DYN_FAIL("invalid shared ELF initializer array");
        for (at = 0; at < size; at += width) {
            uint64_t code = elf_value(file + array_offset + at, width, big_endian), low = 0, high = relative_count, slot = array_offset + at;
            if (!code || code == (width == 8u ? UINT64_MAX : UINT32_MAX)) continue;
            while (low < high) {
                uint64_t mid = low + (high - low) / 2;
                if (fixups[mid].offset < slot) low = mid + 1;
                else high = mid;
            }
            if (low == relative_count || fixups[low].offset != slot || !reb_elf_function_at(loads, count, machine, code))
                DYN_FAIL("initializer pointer is not a restored relative executable address");
        }
    }
    free(fixups);
    return 1;
failed:
    free(fixups);
    *error = failure;
    return 0;
#undef DYN_FAIL
#undef DYN16
#undef DYN32
}

static uint8_t *rebuild_elf(xxdebug_script *s, uint64_t header, uint64_t oep, size_t *out, const char **error)
{
    const uint64_t limit = 256u * 1024u * 1024u;
    const uint64_t max_address = UINT64_C(9007199254740991);
    uint8_t eh[64], *phdrs = NULL, *file = NULL, *segment = NULL;
    ElfLoad loads[128];
    unsigned count = 0, i, j, is64, ehsize, phsize, phnum, machine;
    int big_endian, dynamic_image;
    uint64_t bias = 0, dynamic_address = 0, dynamic_offset = 0, dynamic_size = 0;
    uint64_t phoff, headers_end, file_size, entry, physical_entry;
    int covers_headers = 0, executable_entry = 0;
    const char *failure = "invalid or unreadable ELF header";
#define REB_ELF16(p) ((uint16_t)elf_value((p), 2, big_endian))
#define REB_ELF32(p) ((uint32_t)elf_value((p), 4, big_endian))
#define REB_ELF64(p) elf_value((p), 8, big_endian)
#define ELF_FAIL(message)    \
    do {                     \
        failure = (message); \
        goto failed;         \
    } while (0)
    *out = 0;
    if (header > max_address - sizeof(eh) || !read_exact(s, header, eh, 16) || memcmp(eh, "\177ELF", 4) || (eh[4] != 1 && eh[4] != 2) || (eh[5] != 1 && eh[5] != 2) ||
        eh[6] != 1)
        goto failed;
    is64 = eh[4] == 2;
    big_endian = eh[5] == 2;
    ehsize = is64 ? 64 : 52;
    phsize = is64 ? 56 : 32;
    if (!read_exact(s, header, eh, ehsize)) goto failed;
    dynamic_image = REB_ELF16(eh + 16) == 3;
    if (REB_ELF16(eh + 16) != 2 && !dynamic_image) ELF_FAIL("ELF rebuild requires ET_EXEC or the supported shared ET_DYN profile");
    machine = REB_ELF16(eh + 18);
    if ((is64 && machine != 62 && machine != 183 && (machine != 8 || !dynamic_image)) || (!is64 && machine != 3 && machine != 40 && machine != 8) ||
        (big_endian && machine != 8) || REB_ELF32(eh + 20) != 1)
        ELF_FAIL("unsupported ELF architecture or byte order");
    if (dynamic_image && ((big_endian && machine != 8) || (machine != 3 && machine != 62 && machine != 40 && machine != 183 && machine != 8)))
        ELF_FAIL("unsupported shared ELF architecture/byte order");
    if (machine == 8) {
        uint32_t flags = REB_ELF32(eh + (is64 ? 48 : 36)), isa = flags & 0xf0000000u, abi = flags & 0xf000u;
        if ((flags & (dynamic_image ? 0x0f000260u : 0x06000020u)) ||
            (is64 ? abi != 0u || (isa != 0x60000000u && isa != 0x80000000u)
                  : (abi && abi != 0x1000u) || (isa != 0u && isa != 0x10000000u && isa != 0x50000000u && isa != 0x70000000u)))
            ELF_FAIL("unsupported MIPS ELF ABI or instruction encoding");
    }
    if (REB_ELF16(eh + (is64 ? 52 : 40)) != ehsize || REB_ELF16(eh + (is64 ? 54 : 42)) != phsize) ELF_FAIL("invalid ELF header or program-header entry size");
    phnum = REB_ELF16(eh + (is64 ? 56 : 44));
    phoff = is64 ? REB_ELF64(eh + 32) : REB_ELF32(eh + 28);
    entry = is64 ? REB_ELF64(eh + 24) : REB_ELF32(eh + 24);
    if (!phnum || phnum > 128 || phoff < ehsize || phoff > limit - (uint64_t)phnum * phsize) ELF_FAIL("invalid ELF program-header table bounds");
    headers_end = phoff + (uint64_t)phnum * phsize;
    if (header > max_address - headers_end) ELF_FAIL("ELF header address overflows");
    physical_entry = machine == 40 ? entry & ~UINT64_C(1) : entry;
    if ((machine == 8 || machine == 183 || (machine == 40 && !(entry & 1))) && (physical_entry & 3)) ELF_FAIL("unaligned ELF original entry point");
    if (dynamic_image) {
        if (entry || oep) ELF_FAIL("shared ELF rebuild requires e_entry=0 and explicit original entry 0");
        executable_entry = 1;
    } else if (entry != oep && (machine != 40 || physical_entry != oep)) ELF_FAIL("ELF original entry does not match the stopped entry point");
    phdrs = (uint8_t *)malloc((size_t)phnum * phsize);
    if (!phdrs) ELF_FAIL("out of memory reading ELF program headers");
    if (!read_exact(s, header + phoff, phdrs, (size_t)phnum * phsize)) ELF_FAIL("cannot read the complete ELF program-header table");
    file_size = headers_end;
    for (i = 0; i < phnum; ++i) {
        const uint8_t *p = phdrs + i * phsize;
        uint32_t type = REB_ELF32(p);
        ElfLoad load;
        uint64_t align;
        if (type == 3) ELF_FAIL("dynamic ELF/PT_INTERP images are unsupported by this rebuild helper");
        if (dynamic_image && type == 7 && (is64 ? REB_ELF64(p + 40) : REB_ELF32(p + 20))) ELF_FAIL("shared ELF TLS is unsupported by this rebuild helper");
        if (type == 2) {
            uint64_t size = is64 ? REB_ELF64(p + 32) : REB_ELF32(p + 16), memory = is64 ? REB_ELF64(p + 40) : REB_ELF32(p + 20);
            if (!dynamic_image) ELF_FAIL("dynamic ELF/PT_INTERP images are unsupported by this rebuild helper");
            if (dynamic_size || !size || size > memory) ELF_FAIL("invalid/duplicate shared ELF PT_DYNAMIC");
            dynamic_address = is64 ? REB_ELF64(p + 16) : REB_ELF32(p + 8);
            dynamic_offset = is64 ? REB_ELF64(p + 8) : REB_ELF32(p + 4);
            dynamic_size = size;
        }
        if (type != 1) continue;
        load.offset = is64 ? REB_ELF64(p + 8) : REB_ELF32(p + 4);
        load.address = is64 ? REB_ELF64(p + 16) : REB_ELF32(p + 8);
        load.filesz = is64 ? REB_ELF64(p + 32) : REB_ELF32(p + 16);
        load.memsz = is64 ? REB_ELF64(p + 40) : REB_ELF32(p + 20);
        load.flags = REB_ELF32(p + (is64 ? 4 : 24));
        align = is64 ? REB_ELF64(p + 48) : REB_ELF32(p + 28);
        if (load.filesz > load.memsz || load.memsz > limit || load.offset > limit || load.filesz > limit - load.offset || load.address > max_address ||
            load.memsz > max_address - load.address)
            ELF_FAIL("invalid ELF PT_LOAD size or address");
        if (!is64 && (load.address > UINT32_MAX || load.memsz > UINT64_C(0x100000000) - load.address)) ELF_FAIL("ELF32 PT_LOAD exceeds its 32-bit virtual address space");
        if (align > 1 && ((align & (align - 1)) || load.address % align != load.offset % align)) ELF_FAIL("invalid ELF PT_LOAD alignment");
        if (!load.offset && load.filesz >= headers_end) {
            if (dynamic_image) {
                uint64_t candidate;
                if (header < load.address) ELF_FAIL("negative shared ELF load bias");
                candidate = header - load.address;
                if (covers_headers && candidate != bias) ELF_FAIL("ambiguous shared ELF header load bias");
                bias = candidate;
                covers_headers = 1;
            } else if (load.address == header) covers_headers = 1;
        }
        if ((load.flags & 1) && physical_entry >= load.address && physical_entry - load.address < load.filesz) executable_entry = 1;
        if (load.offset + load.filesz > file_size) file_size = load.offset + load.filesz;
        loads[count++] = load;
    }
    if (!count || !covers_headers || !executable_entry) ELF_FAIL("ELF header or original entry is outside its file-backed PT_LOAD segments");
    if (dynamic_image) {
        if (!dynamic_size) ELF_FAIL("shared ELF requires PT_DYNAMIC metadata");
        for (i = 0; i < count; ++i) {
            if (loads[i].address > max_address - bias || loads[i].memsz > max_address - bias - loads[i].address ||
                (!is64 && (bias > UINT32_MAX || loads[i].address > UINT32_MAX - bias || loads[i].memsz > UINT64_C(0x100000000) - bias - loads[i].address)))
                ELF_FAIL("shared ELF runtime PT_LOAD address overflows");
            for (j = 0; j < i; ++j)
                if (loads[i].address < loads[j].address + loads[j].memsz && loads[j].address < loads[i].address + loads[i].memsz)
                    ELF_FAIL("overlapping shared ELF PT_LOAD segments");
        }
    }
    /* A non-load program header must not refer to bytes unavailable in the
     * stopped image (for example, a detached PT_NOTE outside every load). */
    for (i = 0; i < phnum; ++i) {
        const uint8_t *p = phdrs + i * phsize;
        uint64_t offset = is64 ? REB_ELF64(p + 8) : REB_ELF32(p + 4);
        uint64_t size = is64 ? REB_ELF64(p + 32) : REB_ELF32(p + 16);
        int covered = !size;
        if (REB_ELF32(p) == 1 || REB_ELF32(p) == 0) continue;
        for (j = 0; j < count && !covered; ++j)
            if (offset >= loads[j].offset && offset - loads[j].offset <= loads[j].filesz && size <= loads[j].filesz - (offset - loads[j].offset)) covered = 1;
        if (!covered) ELF_FAIL("non-load ELF metadata is not available in a PT_LOAD segment");
    }
    file = (uint8_t *)calloc(1, (size_t)file_size);
    if (!file) ELF_FAIL("out of memory rebuilding ELF");
    for (i = 0; i < count; ++i) {
        ElfLoad *load = &loads[i];
        if (!load->filesz) continue;
        segment = (uint8_t *)malloc((size_t)load->filesz);
        if (!segment) ELF_FAIL("out of memory reading ELF segment");
        if (!read_exact(s, bias + load->address, segment, (size_t)load->filesz)) ELF_FAIL("cannot read a complete ELF PT_LOAD segment");
        for (j = 0; j < i; ++j) {
            uint64_t start = load->offset > loads[j].offset ? load->offset : loads[j].offset;
            uint64_t end = load->offset + load->filesz;
            if (end > loads[j].offset + loads[j].filesz) end = loads[j].offset + loads[j].filesz;
            if (start < end && memcmp(file + (size_t)start, segment + (size_t)(start - load->offset), (size_t)(end - start)))
                ELF_FAIL("overlapping ELF file segments contain different bytes");
        }
        memcpy(file + (size_t)load->offset, segment, (size_t)load->filesz);
        free(segment);
        segment = NULL;
    }
    if (dynamic_image && !reb_elf_shared_normalize(s, file, (size_t)file_size, loads, count, bias, is64 ? 8u : 4u, machine, big_endian, dynamic_address, dynamic_offset,
                                                   dynamic_size, headers_end, &failure))
        goto failed;
    /* UPX leaves its final syscall escape hatch in reserved e_ident bytes.
     * Canonical ELF padding is zero; OSABI and ABI version remain intact. */
    memset(file + 9, 0, 7);
    /* Section headers and debug information need not be mapped. Remove the
     * stale table reference while retaining all executable program headers. */
    memset(file + (is64 ? 40 : 32), 0, is64 ? 8 : 4); /* e_shoff */
    memset(file + (is64 ? 58 : 46), 0, 6);            /* e_shentsize/num/strndx */
    free(phdrs);
    *out = (size_t)file_size;
    return file;
failed:
    free(segment);
    free(file);
    free(phdrs);
    *error = failure;
    return NULL;
#undef ELF_FAIL
#undef REB_ELF16
#undef REB_ELF32
#undef REB_ELF64
}

/* ------------------------------------------------------------ DOS MZ rebuild  */

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static uint8_t *rebuild_mz(xxdebug_script *s, uint32_t load_segment, uint32_t image_size, uint16_t minalloc, uint16_t maxalloc, size_t *out, const char **error)
{
    xxdebugscript_registers registers;
    uint8_t *file = NULL, *body;
    size_t header_size, file_size, overlay_offset = 0, overlay_size = 0, i;
    uint32_t load_base = load_segment << 4, code_address, stack_address, paragraphs, available, allocated;
    uint32_t last = 0;
    int add_overlay = 0;
    const char *failure = "invalid DOS MZ rebuild metadata";
#define MZ_FAIL(message)     \
    do {                     \
        failure = (message); \
        goto failed;         \
    } while (0)
    *out = 0;
    if (!option_boolean(s, "ADD_OVERLAY", 0, &add_overlay)) return NULL;
    if (!s->file || s->file_size < 28 || s->pe.is_pe || !((s->file[0] == 'M' && s->file[1] == 'Z') || (s->file[0] == 'Z' && s->file[1] == 'M')))
        MZ_FAIL("MZ rebuilding requires a DOS MZ input");
    if (!load_segment || load_segment > UINT16_MAX || !image_size || load_base >= 0xa0000u || image_size > 0xa0000u - load_base)
        MZ_FAIL("DOS MZ module lies outside conventional memory");
    if (maxalloc < minalloc) MZ_FAIL("DOS MZ maximum allocation is below its minimum");
    if (target_get_registers(s, &registers) != XXDEBUGSCRIPT_OK || registers.mode != XXDEBUGSCRIPT_MODE_X86_16 || registers.ip > UINT16_MAX ||
        registers.gpr[4] > UINT16_MAX)
        MZ_FAIL("DOS MZ rebuilding requires stopped 16-bit registers");
    code_address = ((uint32_t)registers.segments[1] << 4) + (uint32_t)registers.ip;
    stack_address = ((uint32_t)registers.segments[2] << 4) + (uint32_t)registers.gpr[4];
    paragraphs = (image_size + 15u) / 16u;
    available = (0xa0000u - load_base) / 16u;
    if (paragraphs > available || minalloc > available - paragraphs) MZ_FAIL("DOS MZ allocation does not fit conventional memory");
    available -= paragraphs;
    allocated = maxalloc < available ? maxalloc : available;
    if (allocated < minalloc) allocated = minalloc;
    if (registers.pc != code_address || code_address < load_base || code_address - load_base >= image_size || stack_address < load_base ||
        stack_address > load_base + (paragraphs + allocated) * 16u)
        MZ_FAIL("DOS MZ entry or stack lies outside its restored module/allocation");
    if (!s->explicit_relocations || !s->relocations_complete || s->relocation_count > UINT16_MAX)
        MZ_FAIL("DOS MZ rebuilding requires a complete SEG16 relocation collection");
    if (s->relocation_count > 1) qsort(s->relocations, s->relocation_count, sizeof(*s->relocations), relocation_compare);
    for (i = 0; i < s->relocation_count; ++i) {
        RelocEntry relocation = s->relocations[i];
        if (relocation.type != 16 || image_size < 2 || relocation.rva > image_size - 2 || (i && relocation.rva < last + 2u))
            MZ_FAIL("invalid, duplicate or overlapping DOS SEG16 relocation");
        last = relocation.rva;
    }
    if (add_overlay) {
        uint32_t pages = rd16(s->file + 4), last_page = rd16(s->file + 2);
        size_t declared, source_header = (size_t)rd16(s->file + 8) * 16u;
        if (!pages || last_page > 511) MZ_FAIL("invalid input MZ overlay bounds");
        declared = (size_t)(pages - 1u) * 512u + (last_page ? last_page : 512u);
        if (source_header < 28 || declared > s->file_size || source_header > declared) MZ_FAIL("input MZ declared size extends outside its file");
        overlay_offset = declared;
        overlay_size = s->file_size - declared;
    }
    header_size = (28u + s->relocation_count * 4u + 15u) & ~(size_t)15u;
    file_size = header_size + image_size;
    if (overlay_size > 0x20000000u - file_size) MZ_FAIL("DOS MZ overlay exceeds the output size limit");
    file = (uint8_t *)calloc(1, file_size + overlay_size);
    if (!file) MZ_FAIL("out of memory rebuilding DOS MZ");
    body = file + header_size;
    if (!read_exact(s, load_base, body, image_size)) MZ_FAIL("cannot read the complete DOS MZ module");
    file[0] = 'M';
    file[1] = 'Z';
    put16(file + 2, (uint16_t)(file_size % 512u));
    put16(file + 4, (uint16_t)((file_size + 511u) / 512u));
    put16(file + 6, (uint16_t)s->relocation_count);
    put16(file + 8, (uint16_t)(header_size / 16u));
    put16(file + 10, minalloc);
    put16(file + 12, maxalloc);
    put16(file + 14, (uint16_t)(registers.segments[2] - load_segment));
    put16(file + 16, (uint16_t)registers.gpr[4]);
    put16(file + 20, (uint16_t)registers.ip);
    put16(file + 22, (uint16_t)(registers.segments[1] - load_segment));
    put16(file + 24, 28);
    for (i = 0; i < s->relocation_count; ++i) {
        uint32_t rva = s->relocations[i].rva;
        put16(body + rva, (uint16_t)(rd16(body + rva) - load_segment));
        put16(file + 28u + i * 4u, (uint16_t)(rva & 15u));
        put16(file + 30u + i * 4u, (uint16_t)(rva >> 4));
    }
    if (overlay_size) memcpy(file + file_size, s->file + overlay_offset, overlay_size);
    *out = file_size + overlay_size;
    return file;
failed:
    free(file);
    *error = failure;
    return NULL;
#undef MZ_FAIL
}

/* ------------------------------------------------------------ DUMPER  */

#define SCRIPT_BUFFER_LIMIT UINT64_C(0x10000000)
#define SCRIPT_EXACT_INTEGER_MAX UINT64_C(0x1fffffffffffff)

/* File mutation must not coerce fractional, negative or imprecise numbers
 * into offsets or byte values. Unlike target addresses these values have no
 * meaningful signed/wrapping interpretation. */
static int buffer_argument(int argc, JSVal *argv, int index, uint64_t maximum, uint64_t *out)
{
    double value;
    if (index >= argc || argv[index].tag != JT_NUM) return 0;
    value = argv[index].u.n;
    if (!isfinite(value) || value < 0.0 || value > (double)maximum || floor(value) != value) return 0;
    *out = (uint64_t)value;
    return 1;
}

static JSVal dumper_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    (void)argc;
    (void)argv;
    return js_num(e ? (double)e->size : 0.0);
}
static JSVal dumper_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    uint64_t off, w = 1;
    uint64_t v = 0;
    size_t i;
    if (!e || !buffer_argument(argc, argv, 0, SCRIPT_EXACT_INTEGER_MAX, &off) || (argc > 1 && !js_is_undefined(argv[1]) && !buffer_argument(argc, argv, 1, 8, &w)) ||
        !w || off > e->size || w > e->size - (size_t)off)
        return js_num(0.0);
    for (i = 0; i < w; i++) v |= (uint64_t)e->data[off + i] << (i * 8);
    return js_num((double)v);
}
static JSVal dumper_write(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    uint64_t off, value, width = 1;
    unsigned i;
    if (!e || !buffer_argument(argc, argv, 0, SCRIPT_EXACT_INTEGER_MAX, &off) || !buffer_argument(argc, argv, 1, SCRIPT_EXACT_INTEGER_MAX, &value) ||
        (argc > 2 && !js_is_undefined(argv[2]) && !buffer_argument(argc, argv, 2, 8, &width)) || !width || (width < 8 && value >= (UINT64_C(1) << (width * 8))) ||
        off > e->size || width > e->size - (size_t)off)
        return js_bool(0);
    for (i = 0; i < width; ++i) e->data[(size_t)off + i] = (uint8_t)(value >> (i * 8));
    return js_bool(1);
}
static JSVal dumper_resize(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    uint64_t requested;
    uint8_t *bytes;
    size_t size;
    if (!e || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &requested) || requested > SIZE_MAX) return js_bool(0);
    size = (size_t)requested;
    if (size == e->size) return js_bool(1);
    if (!size) {
        free(e->data);
        e->data = NULL;
        e->size = 0;
        return js_bool(1);
    }
    bytes = (uint8_t *)realloc(e->data, size);
    if (!bytes) return js_bool(0);
    if (size > e->size) memset(bytes + e->size, 0, size - e->size);
    e->data = bytes;
    e->size = size;
    return js_bool(1);
}
static JSVal dumper_copy_from(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    DumpEntry *out = dump_of(s, c, self);
    DumpEntry *in = argc > 0 ? dump_of(s, c, argv[0]) : NULL;
    uint64_t source, destination, length;
    if (!out || !in || !buffer_argument(argc, argv, 1, in->size, &source) ||
        !buffer_argument(argc, argv, 2, out->size, &destination) ||
        !buffer_argument(argc, argv, 3, SCRIPT_BUFFER_LIMIT, &length) ||
        length > in->size - source || length > out->size - destination)
        return js_bool(0);
    if (length) memmove(out->data + (size_t)destination, in->data + (size_t)source, (size_t)length);
    return js_bool(1);
}
static JSVal dumper_pe_checksum(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    size_t nt, offset;
    (void)argc;
    (void)argv;
    if (!e || e->size < 64u || e->size > SCRIPT_BUFFER_LIMIT || e->data[0] != 'M' || e->data[1] != 'Z') return js_null();
    nt = rd32(e->data + 0x3c);
    if (nt < 64u || (nt & 1u) || nt > e->size || e->size - nt < 92u ||
        rd32(e->data + nt) != 0x4550u || rd16(e->data + nt + 20u) < 68u ||
        (rd16(e->data + nt + 24u) != 0x10bu && rd16(e->data + nt + 24u) != 0x20bu))
        return js_null();
    offset = nt + 88u;
    return js_num((double)xx_pe_checksum(e->data, e->size, offset));
}
/* Stage in the destination directory so publication never needs a cross-device
 * copy. New destinations use no-replace publication; replacement is explicit. */
static int dumper_save_file(const xxdebug_script *s, const char *path, const uint8_t *data, size_t size, int overwrite)
{
    char *temporary = NULL;
    size_t path_size;
    int ok = 0;
    if (!path || !*path) return 0;
    path_size = strlen(path);
    if (path_size > SIZE_MAX - 64u) return 0;
    temporary = (char *)malloc(path_size + 64u);
    if (!temporary) return 0;
    temporary[0] = 0;
#ifdef _WIN32
    {
        static volatile LONG sequence;
        HANDLE output = INVALID_HANDLE_VALUE;
        DWORD attributes = GetFileAttributesA(path), old_attributes = INVALID_FILE_ATTRIBUTES;
        int existed = attributes != INVALID_FILE_ATTRIBUTES;
        unsigned attempt;
        if (existed) {
            HANDLE input_handle, output_handle;
            BY_HANDLE_FILE_INFORMATION input_info, output_info;
            int same_input = 0;
            old_attributes = attributes;
            if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) || (attributes & FILE_ATTRIBUTE_DIRECTORY) || !overwrite) goto done;
            input_handle = CreateFileA(s->target_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            output_handle = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (input_handle != INVALID_HANDLE_VALUE && output_handle != INVALID_HANDLE_VALUE && GetFileInformationByHandle(input_handle, &input_info) &&
                GetFileInformationByHandle(output_handle, &output_info))
                same_input = input_info.dwVolumeSerialNumber == output_info.dwVolumeSerialNumber && input_info.nFileIndexHigh == output_info.nFileIndexHigh &&
                             input_info.nFileIndexLow == output_info.nFileIndexLow;
            if (input_handle != INVALID_HANDLE_VALUE) CloseHandle(input_handle);
            if (output_handle != INVALID_HANDLE_VALUE) CloseHandle(output_handle);
            if (same_input) goto done;
        }
        for (attempt = 0; attempt < 128u; ++attempt) {
            snprintf(temporary, path_size + 64u, "%s.tmp.%08lx.%08lx", path, (unsigned long)GetCurrentProcessId(),
                     (unsigned long)InterlockedIncrement(&sequence));
            output = CreateFileA(temporary, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (output != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS) break;
        }
        if (output == INVALID_HANDLE_VALUE) goto done;
        {
            size_t offset = 0;
            while (offset < size) {
                DWORD chunk = size - offset > 1024u * 1024u ? 1024u * 1024u : (DWORD)(size - offset), written = 0;
                if (!WriteFile(output, data + offset, chunk, &written, NULL) || !written) goto done;
                offset += written;
            }
        }
        if (existed && old_attributes != INVALID_FILE_ATTRIBUTES && !SetFileAttributesA(temporary, old_attributes & ~FILE_ATTRIBUTE_REPARSE_POINT)) goto done;
        if (!FlushFileBuffers(output)) goto done;
        if (!CloseHandle(output)) {
            output = INVALID_HANDLE_VALUE;
            goto done;
        }
        output = INVALID_HANDLE_VALUE;
        if (overwrite && existed)
            ok = ReplaceFileA(path, temporary, NULL, REPLACEFILE_WRITE_THROUGH, NULL, NULL) != 0;
        else
            ok = MoveFileExA(temporary, path, MOVEFILE_WRITE_THROUGH) != 0;
    done:
        if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
        if (!ok && *temporary) DeleteFileA(temporary);
    }
#else
    {
        struct stat input_stat, output_stat;
        int output_exists = lstat(path, &output_stat) == 0, descriptor = -1;
        mode_t old_mode = 0;
        size_t offset = 0;
        if (output_exists) {
            if (S_ISLNK(output_stat.st_mode) || !S_ISREG(output_stat.st_mode) || !overwrite) goto done;
            if (s->target_path && stat(s->target_path, &input_stat) == 0 && input_stat.st_dev == output_stat.st_dev && input_stat.st_ino == output_stat.st_ino) goto done;
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
            if (s->telemetry) {
                struct stat report;
                if (fstat(fileno(s->telemetry->stream), &report) == 0 &&
                    report.st_dev == output_stat.st_dev && report.st_ino == output_stat.st_ino) goto done;
            }
#endif
            old_mode = output_stat.st_mode & 07777;
        }
        snprintf(temporary, path_size + 64u, "%s.tmp.XXXXXX", path);
        descriptor = mkstemp(temporary);
        if (descriptor < 0) goto done;
        while (offset < size) {
            ssize_t written = write(descriptor, data + offset, size - offset);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) goto done;
            offset += (size_t)written;
        }
        if ((output_exists && fchmod(descriptor, old_mode) != 0) || fsync(descriptor) != 0) goto done;
        if (close(descriptor) != 0) {
            descriptor = -1;
            goto done;
        }
        descriptor = -1;
        if (overwrite && output_exists) {
            ok = rename(temporary, path) == 0;
        } else if (link(temporary, path) == 0) {
            ok = 1;
            unlink(temporary);
        }
    done:
        if (descriptor >= 0) close(descriptor);
        if (!ok && *temporary) unlink(temporary);
    }
#endif
    free(temporary);
    return ok;
}

#ifdef XXDEBUGSCRIPT_HAVE_EMUL
static void report_dump(xxds_telemetry *t, const char *kind, uint64_t elapsed, const uint8_t *bytes, size_t size)
{
    PeView view;
    pe_parse(&view, bytes, size);
    fprintf(t->stream, "{\"kind\":\"%s\",\"stage\":%" PRIu64 ",\"elapsed_ns\":%" PRIu64
            ",\"output_bytes\":%zu,\"sections\":[", kind, t->stage, elapsed, size);
    for (unsigned i = 0; i < view.section_count; ++i) {
        const PeSection *section = &view.sections[i];
        fprintf(t->stream, "%s{\"raw_bytes\":%" PRIu32 ",\"virtual_bytes\":%" PRIu32 "}",
                i ? "," : "", section->rawsize, section->vsize);
    }
    fputs("]}\n", t->stream);
}
#endif

static JSVal dumper_save(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *e = dump_of(s, c, self);
    char *path;
    int overwrite = 0, ok = 0;
    if (!e || argc != 1) return js_bool(0);
    path = js_to_cstr(c, argv[0]);
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    uint64_t start = s->telemetry ? xxds_now_ns() : 0;
#endif
    if (path && option_boolean(s, "OVERWRITE", 0, &overwrite)) ok = dumper_save_file(s, path, e->data, e->size, overwrite);
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    if (s->telemetry && ok) report_dump(s->telemetry, "save", xxds_elapsed_ns(start), e->data, e->size);
#endif
    free(path);
    return js_bool(ok);
}
static JSVal dumper_is_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    PeView pe;
    (void)argc;
    (void)argv;
    if (!e) return js_bool(0);
    pe_parse(&pe, e->data, e->size);
    return js_bool(pe.is_pe);
}
static JSVal dumper_is_elf(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    (void)argc;
    (void)argv;
    return js_bool(e && e->size >= 16 && !memcmp(e->data, "\177ELF", 4) && (e->data[4] == 1 || e->data[4] == 2));
}
static JSVal dumper_is_macho(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    (void)argc;
    (void)argv;
    return js_bool(e && e->size >= 28 && (rd32(e->data) == UINT32_C(0xfeedface) || rd32(e->data) == UINT32_C(0xfeedfacf)));
}
static JSVal dumper_is_mz(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of((xxdebug_script *)u, c, self);
    uint32_t nt = 0;
    (void)argc;
    (void)argv;
    if (!e || e->size < 28 || !((e->data[0] == 'M' && e->data[1] == 'Z') || (e->data[0] == 'Z' && e->data[1] == 'M'))) return js_bool(0);
    if (e->size >= 64) nt = rd32(e->data + 60);
    return js_bool(!(nt && nt <= e->size && e->size - nt >= 4 && !memcmp(e->data + nt, "PE\0\0", 4)));
}

static JSVal dumper_decompress_lzma(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_lzmat(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_aplib(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_andpakk(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_andpakk18(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_crc32(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *entry = dump_of((xxdebug_script *)u, c, self);
    (void)argv;
    if (!entry || argc) return js_throw(c, "crc32 expects an owned DUMPER and no arguments");
    return js_num(xx_crc32_calc(0, entry->data, entry->size));
}
static JSVal dumper_md5(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *entry = dump_of(u, c, self);
    uint8_t digest[16];
    static const char digits[] = "0123456789abcdef";
    char hex[32];
    size_t i;
    (void)argv;
    if (!entry || argc || !xx_md5_memory(entry->data, entry->size, digest))
        return js_throw(c, "md5 expects an owned DUMPER and no arguments");
    for (i = 0; i < sizeof(digest); ++i) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    return js_strn(c, hex, sizeof(hex));
}
static JSVal owned_dumper(xxdebug_script *s, uint8_t *data, size_t size);
static JSVal dumper_slice(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_find_bytes(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_resources(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_resource_entries(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_assembly_info(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_type_present(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_save_to(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_deflate(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_gzip(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_zlib(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decompress_lzip(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decrypt_aes(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_decrypt_tea_variant(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);
static JSVal dumper_to_assembly(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u);

static JSVal make_dumper(xxdebug_script *s, int index, int is_pe)
{
    JSCtx *c = s->js;
    JSVal o;
    if (index < 0) return js_null();
    o = js_new_object(c);
    js_set(c, o, "_h", js_num((double)index));
    js_def_method(c, o, "size", dumper_size, 0, s);
    js_def_method(c, o, "read", dumper_read, 2, s);
    js_def_method(c, o, "write", dumper_write, 3, s);
    js_def_method(c, o, "resize", dumper_resize, 1, s);
    js_def_method(c, o, "copyFrom", dumper_copy_from, 4, s);
    js_def_method(c, o, "peChecksum", dumper_pe_checksum, 0, s);
    js_def_method(c, o, "decompressLzma", dumper_decompress_lzma, 1, s);
    js_def_method(c, o, "decompressLzmat", dumper_decompress_lzmat, 1, s);
    js_def_method(c, o, "decompressAplib", dumper_decompress_aplib, 1, s);
    js_def_method(c, o, "decompressAndpakk", dumper_decompress_andpakk, 1, s);
    js_def_method(c, o, "decompressAndpakk18", dumper_decompress_andpakk18, 1, s);
    js_def_method(c, o, "crc32", dumper_crc32, 0, s);
    js_def_method(c, o, "md5", dumper_md5, 0, s);
    js_def_method(c, o, "slice", dumper_slice, 2, s);
    js_def_method(c, o, "findBytes", dumper_find_bytes, 3, s);
    js_def_method(c, o, "resources", dumper_resources, 0, s);
    js_def_method(c, o, "resourceEntries", dumper_resource_entries, 0, s);
    js_def_method(c, o, "assemblyInfo", dumper_assembly_info, 0, s);
    js_def_method(c, o, "isNetTypePresent", dumper_type_present, 2, s);
    js_def_method(c, o, "saveTo", dumper_save_to, 2, s);
    js_def_method(c, o, "decompressDeflate", dumper_decompress_deflate, 1, s);
    js_def_method(c, o, "decompressGzip", dumper_decompress_gzip, 1, s);
    js_def_method(c, o, "decompressZlib", dumper_decompress_zlib, 1, s);
    js_def_method(c, o, "decompressLzip", dumper_decompress_lzip, 1, s);
    js_def_method(c, o, "decryptAesCbc", dumper_decrypt_aes, 2, s);
    js_def_method(c, o, "decryptTeaVariant", dumper_decrypt_tea_variant, 4, s);
    js_def_method(c, o, "toAssembly", dumper_to_assembly, 2, s);
    js_def_method(c, o, "save", dumper_save, 1, s);
    js_def_method(c, o, "isPE", dumper_is_pe, 0, s);
    js_def_method(c, o, "isELF", dumper_is_elf, 0, s);
    js_def_method(c, o, "isMZ", dumper_is_mz, 0, s);
    js_def_method(c, o, "isMachO", dumper_is_macho, 0, s);
    (void)is_pe;
    return o;
}

/* Known-size LZMA-Alone transport. Some producers omit an EOS marker;
 * the declared size bounds decoding, and trailing encoder padding is allowed. */
static JSVal dumper_decompress_lzma(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *e = dump_of(s, c, self);
    uint64_t maximum, declared;
    uint8_t *bytes;
    size_t written = 0;
    if (!e || argc != 1 || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum || e->size < 18u) return js_null();
    declared = (uint64_t)rd32(e->data + 5) | ((uint64_t)rd32(e->data + 9) << 32);
    if (!declared || declared > maximum || declared > SIZE_MAX || rd32(e->data + 1) > UINT32_C(0x1000000)) return js_null();
    bytes = (uint8_t *)malloc((size_t)declared);
    if (!bytes) return js_null();
    if (!xx_lzma_decompress_memory(e->data + 13, e->size - 13u, e->data, 5u, (int64_t)declared, bytes, (size_t)declared, &written) || written != (size_t)declared) {
        free(bytes);
        return js_null();
    }
    return owned_dumper(s, bytes, written);
}

static JSVal owned_dumper(xxdebug_script *s, uint8_t *data, size_t size)
{
    PeView pe;
    int index;
    pe_parse(&pe, data, size);
    index = dump_add(s, data, size, pe.is_pe, 0);
    return make_dumper(s, index, pe.is_pe);
}
static JSVal decompress_lzmat_buffer(xxdebug_script *s, const uint8_t *data, size_t size, int argc, JSVal *argv)
{
    uint64_t maximum;
    uint8_t *bytes;
    size_t written = 0;
    if (argc != 1 || !size || size > SCRIPT_BUFFER_LIMIT || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum || maximum > SIZE_MAX)
        return js_null();
    bytes = (uint8_t *)malloc((size_t)maximum);
    if (!bytes) return js_null();
    if (!xx_lzmat_decompress(data, size, bytes, (size_t)maximum, &written)) {
        free(bytes);
        return js_null();
    }
    if (written < (size_t)maximum) {
        uint8_t *smaller = (uint8_t *)realloc(bytes, written ? written : 1U);
        if (smaller) bytes = smaller;
    }
    return owned_dumper(s, bytes, written);
}
static JSVal dumper_decompress_lzmat(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *entry = dump_of(s, c, self);
    return entry ? decompress_lzmat_buffer(s, entry->data, entry->size, argc, argv) : js_null();
}

static JSVal dumper_decompress_aplib(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *entry = dump_of(s, c, self);
    uint64_t maximum;
    uint8_t *bytes;
    size_t written = 0;
    if (!entry) return js_null();
    if (argc != 1 || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum || maximum > SIZE_MAX) return js_throw(c, "decompressAplib expects a maximum output size");
    bytes = (uint8_t *)malloc((size_t)maximum);
    if (!bytes) return js_null();
    if (!xx_aplib_decompress(entry->data, entry->size, bytes, (size_t)maximum, &written)) {
        free(bytes);
        return js_null();
    }
    if (written < (size_t)maximum) {
        uint8_t *smaller = (uint8_t *)realloc(bytes, written ? written : 1U);
        if (smaller) bytes = smaller;
    }
    return owned_dumper(s, bytes, written);
}
static JSVal dumper_decompress_andpakk(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *entry = dump_of(s, c, self);
    uint64_t maximum;
    uint8_t *bytes;
    size_t written = 0;
    if (!entry) return js_null();
    if (argc != 1 || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum || maximum > SIZE_MAX) return js_throw(c, "decompressAndpakk expects a maximum output size");
    bytes = (uint8_t *)malloc((size_t)maximum);
    if (!bytes) return js_null();
    if (!xx_andpakk_cm_decompress(entry->data, entry->size, bytes, (size_t)maximum, &written)) {
        free(bytes);
        return js_null();
    }
    if (written < (size_t)maximum) {
        uint8_t *smaller = (uint8_t *)realloc(bytes, written ? written : 1U);
        if (smaller) bytes = smaller;
    }
    return owned_dumper(s, bytes, written);
}
static JSVal dumper_decompress_andpakk18(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    DumpEntry *entry = dump_of(s, c, self);
    uint64_t maximum;
    uint8_t *bytes;
    size_t written = 0;
    if (!entry) return js_null();
    if (argc != 1 || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum || maximum > SIZE_MAX)
        return js_throw(c, "decompressAndpakk18 expects a maximum output size");
    bytes = (uint8_t *)malloc((size_t)maximum);
    if (!bytes) return js_null();
    if (!xx_andpakk18_cm_decompress(entry->data, entry->size, bytes, (size_t)maximum, &written)) {
        free(bytes);
        return js_null();
    }
    if (written < (size_t)maximum) {
        uint8_t *smaller = (uint8_t *)realloc(bytes, written ? written : 1U);
        if (smaller) bytes = smaller;
    }
    return owned_dumper(s, bytes, written);
}
static JSVal slice_bytes(xxdebug_script *s, const uint8_t *data, size_t size, int argc, JSVal *argv)
{
    uint64_t offset, length;
    uint8_t *copy;
    if (argc != 2 || !buffer_argument(argc, argv, 0, size, &offset) || !buffer_argument(argc, argv, 1, SCRIPT_BUFFER_LIMIT, &length) || length > size - offset)
        return js_throw(s->js, "slice range exceeds buffer");
    copy = malloc(length ? (size_t)length : 1);
    if (!copy) return js_null();
    if (length) memcpy(copy, data + (size_t)offset, (size_t)length);
    return owned_dumper(s, copy, (size_t)length);
}
static JSVal dumper_slice(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    return e ? slice_bytes(u, e->data, e->size, argc, argv) : js_null();
}
static int byte_array(JSCtx *c, JSVal array, uint8_t *bytes, size_t maximum, size_t *length)
{
    int64_t count, i;
    if (!js_is_array(array) || (count = js_array_length(c, array)) < 0 || (uint64_t)count > maximum) return 0;
    for (i = 0; i < count; ++i) {
        JSVal item = js_get_index(c, array, (uint32_t)i);
        uint64_t value;
        int valid = buffer_argument(1, &item, 0, 255, &value);
        js_release(c, item);
        if (!valid) return 0;
        bytes[i] = (uint8_t)value;
    }
    *length = (size_t)count;
    return 1;
}
static JSVal find_bytes(xxdebug_script *s, const uint8_t *data, size_t size, int argc, JSVal *argv)
{
    uint64_t offset, length;
    uint8_t *pattern;
    size_t n, at, end;
    JSVal result = js_num(-1);
    if (argc != 3 || !buffer_argument(argc, argv, 0, size, &offset) || !buffer_argument(argc, argv, 1, size, &length) || length > size - offset)
        return js_throw(s->js, "findBytes range exceeds buffer");
    pattern = malloc(0x10000);
    if (!pattern) return js_null();
    if (!byte_array(s->js, argv[2], pattern, 0x10000, &n) || !n) {
        free(pattern);
        return js_throw(s->js, "findBytes expects a nonempty byte Array");
    }
    end = (size_t)(offset + length);
    for (at = (size_t)offset; n <= end - at; ++at) {
        const uint8_t *next = memchr(data + at, pattern[0], end - at - n + 1);
        if (!next) break;
        at = (size_t)(next - data);
        if (!memcmp(next, pattern, n)) {
            result = js_num((double)at);
            break;
        }
    }
    free(pattern);
    return result;
}
static JSVal dumper_find_bytes(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    return e ? find_bytes(u, e->data, e->size, argc, argv) : js_null();
}
static JSVal dumper_resources(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    (void)argv;
    if (!e || argc) return js_throw(c, "resources expects no arguments");
    return xxdebugscript_manifest_resources(c, e->data, e->size);
}
static JSVal dumper_resource_entries(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    (void)argv;
    if (!e || argc) return js_throw(c, "resourceEntries expects no arguments");
    return xxdebugscript_resource_entries(c, e->data, e->size);
}
static JSVal dumper_assembly_info(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    (void)argv;
    if (!e || argc) return js_throw(c, "assemblyInfo expects no arguments");
    return xxdebugscript_assembly_info(c, e->data, e->size);
}
static JSVal dumper_save_to(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    if (!e || argc != 2 || argv[0].tag != JT_STR || argv[1].tag != JT_STR || js_str_len(argv[0]) != strlen(js_str_data(argv[0])) ||
        js_str_len(argv[1]) != strlen(js_str_data(argv[1])))
        return js_throw(c, "saveTo expects an output directory and relative filename");
    return js_bool(xxdebugscript_save_relative(e->data, e->size, js_str_data(argv[0]), js_str_data(argv[1])));
}
static JSVal dumper_type_present(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    if (!e || argc != 2 || argv[0].tag != JT_STR || argv[1].tag != JT_STR || js_str_len(argv[0]) > 0x10000 || js_str_len(argv[1]) > 0x10000 || !js_str_len(argv[1]) ||
        js_str_len(argv[0]) != strlen(js_str_data(argv[0])) || js_str_len(argv[1]) != strlen(js_str_data(argv[1])))
        return js_throw(c, "isNetTypePresent expects namespace and type-name strings");
    return xxdebugscript_net_type_present(c, e->data, e->size, js_str_data(argv[0]), js_str_data(argv[1]));
}
/* xxfclib owns the stream algorithms and checksum checks. A fixed-capacity
 * borrowed destination makes maxOutput a hard limit during decompression. */
static JSVal decompress_buffer(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u, int mode)
{
    xxdebug_script *s = u;
    DumpEntry *e = dump_of(s, c, self);
    uint64_t maximum;
    uint8_t *bytes = NULL;
    xx_io_device *src = NULL, *dst = NULL;
    xx_pd_struct pd = xx_pd_init();
    int64_t consumed = 0, stream_size = 0, produced;
    int ok = 0;
    if (!e || argc != 1 || !buffer_argument(argc, argv, 0, SCRIPT_BUFFER_LIMIT, &maximum) || !maximum) return js_null();
    bytes = malloc((size_t)maximum);
    if (!bytes) return js_null();
    dst = xx_io_mem_open(bytes, (size_t)maximum);
    src = xx_io_mem_open_ro(e->data, e->size);
    if (!dst || !src) goto done;
    if (mode == 0) {
        ok = xx_deflate_unpack_device_ex(src, 0, (int64_t)e->size, dst, false, 0, NULL, 0, &consumed, &pd) && consumed == (int64_t)e->size;
    } else if (mode == 1) {
        bool cut = false;
        uint64_t checked = 0;
        ok = xx_gz_decode_stream(src, 0, dst, &stream_size, &cut, &checked, &pd) && !cut && stream_size == (int64_t)e->size;
    } else if (mode == 2) {
        ok = e->size >= 6 && xx_zlib_stream_header_is_valid(e->data, e->size) &&
             xx_deflate_unpack_device_ex(src, 2, (int64_t)e->size - 6, dst, false, (size_t)1 << ((e->data[0] >> 4) + 8), NULL, 0, &consumed, &pd) &&
             consumed == (int64_t)e->size - 6;
    } else {
        size_t members = 0;
        ok = xx_lzip_decode_device(src, 0, (int64_t)e->size, dst, &stream_size, &members, &pd);
    }
    produced = xx_io_tell(dst);
    if (produced < 0 || (uint64_t)produced > maximum) ok = 0;
    if (ok && mode == 2) ok = xx_zlib_stream_trailer_matches(e->data, e->size, bytes, (size_t)produced);
    if (ok) {
        uint8_t *smaller = realloc(bytes, produced ? (size_t)produced : 1);
        if (smaller) bytes = smaller;
        xx_io_close(src);
        xx_io_close(dst);
        return owned_dumper(s, bytes, (size_t)produced);
    }
done:
    if (src) xx_io_close(src);
    if (dst) xx_io_close(dst);
    free(bytes);
    return js_null();
}
static JSVal dumper_decompress_deflate(JSCtx *c, JSVal t, int n, JSVal *a, void *u)
{
    return decompress_buffer(c, t, n, a, u, 0);
}
static JSVal dumper_decompress_gzip(JSCtx *c, JSVal t, int n, JSVal *a, void *u)
{
    return decompress_buffer(c, t, n, a, u, 1);
}
static JSVal dumper_decompress_zlib(JSCtx *c, JSVal t, int n, JSVal *a, void *u)
{
    return decompress_buffer(c, t, n, a, u, 2);
}
static JSVal dumper_decompress_lzip(JSCtx *c, JSVal t, int n, JSVal *a, void *u)
{
    return decompress_buffer(c, t, n, a, u, 3);
}
static JSVal dumper_decrypt_aes(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self);
    uint8_t key[32], iv[16], *bytes, padding;
    size_t key_size, iv_size, i;
    if (!e || argc != 2 || !byte_array(c, argv[0], key, sizeof(key), &key_size) || (key_size != 16 && key_size != 24 && key_size != 32) ||
        !byte_array(c, argv[1], iv, sizeof(iv), &iv_size) || iv_size != 16)
        return js_throw(c, "decryptAesCbc expects key and IV byte Arrays");
    if (!e->size || e->size % 16 || !(bytes = malloc(e->size))) return js_null();
    if (!xx_aes_cbc_decrypt(e->data, e->size, key, key_size, iv, bytes)) {
        free(bytes);
        return js_null();
    }
    padding = bytes[e->size - 1];
    if (!padding || padding > 16) {
        free(bytes);
        return js_null();
    }
    for (i = 0; i < padding; ++i)
        if (bytes[e->size - 1 - i] != padding) {
            free(bytes);
            return js_null();
        }
    return owned_dumper(u, bytes, e->size - padding);
}
/* The additive TEA variant used by AverCryptor and Pohernah. It differs
 * from standard TEA in the order and grouping of its subtractions. */
static JSVal dumper_decrypt_tea_variant(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *entry = dump_of(u, c, self);
    uint64_t offset, size, passes, value;
    uint32_t key[4];
    size_t i;
    if (!entry || argc != 4 ||
        !buffer_argument(argc, argv, 0, entry->size, &offset) ||
        !buffer_argument(argc, argv, 1, entry->size - offset, &size) ||
        !buffer_argument(argc, argv, 3, 250, &passes) ||
        !size || size % 8 || !passes || size / 8 * passes > UINT64_C(16000000) ||
        !js_is_array(argv[2]) || js_array_length(c, argv[2]) != 4)
        return js_throw(c, "decryptTeaVariant expects a bounded block range, four key words and 1 to 250 passes");
    for (i = 0; i < 4; ++i) {
        JSVal word = js_get_index(c, argv[2], (uint32_t)i);
        if (!buffer_argument(1, &word, 0, UINT32_MAX, &value))
            return js_throw(c, "decryptTeaVariant key words must be unsigned 32-bit integers");
        key[i] = (uint32_t)value;
    }
    for (i = (size_t)offset; i < (size_t)(offset + size); i += 8) {
        uint8_t *block = entry->data + i;
        uint32_t left = rd32(block), right = rd32(block + 4);
        unsigned pass;
        for (pass = 0; pass < passes; ++pass) {
            uint32_t sum = UINT32_C(0xc6ef3720);
            unsigned round;
            for (round = 0; round < 32; ++round) {
                right -= (left << 4) + (key[2] ^ left) + ((left >> 5) ^ sum) + key[3];
                left -= (right << 4) + (key[0] ^ right) + ((right >> 5) ^ sum) + key[1];
                sum -= UINT32_C(0x9e3779b9);
            }
        }
        put32(block, left);
        put32(block + 4, right);
    }
    return js_bool(1);
}

static JSVal dumper_to_assembly(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    DumpEntry *e = dump_of(u, c, self), *donor;
    uint64_t token;
    uint8_t *library = NULL, *copy;
    size_t size = 0;
    const char *error = NULL;
    if (!e || argc != 2 || !(donor = dump_of(u, c, argv[0])) || !buffer_argument(argc, argv, 1, UINT32_MAX, &token))
        return js_throw(c, "toAssembly expects an identity donor DUMPER and managed entry token");
    if (!xx_dotnet_promote_module(e->data, e->size, donor->data, donor->size, (uint32_t)token, (size_t)SCRIPT_BUFFER_LIMIT, &library, &size, &error))
        return js_throw(c, "DotNet: %s", error ? error : "cannot promote module");
    copy = malloc(size ? size : 1);
    if (copy && size) memcpy(copy, library, size);
    xx_dotnet_edit_free(library);
    return copy ? owned_dumper(u, copy, size) : js_null();
}

/* ------------------------------------------------------------ breakpoints  */

static BpEntry *bp_add(xxdebug_script *s, uint32_t id, JSVal cb, int shots)
{
    BpEntry *e;
    if (s->bp_count == s->bp_cap) {
        int n = s->bp_cap ? s->bp_cap * 2 : 8;
        BpEntry *grown = (BpEntry *)realloc(s->bps, (size_t)n * sizeof(*s->bps));
        if (!grown) return NULL;
        s->bps = grown;
        s->bp_cap = n;
    }
    e = &s->bps[s->bp_count++];
    memset(e, 0, sizeof(*e));
    e->id = id;
    e->cb = js_dup(cb);
    e->shots = shots;
    e->used = 1;
    return e;
}
static BpEntry *bp_find(xxdebug_script *s, uint32_t id)
{
    int i;
    for (i = 0; i < s->bp_count; i++)
        if (s->bps[i].used && s->bps[i].id == id) return &s->bps[i];
    return NULL;
}

static JSVal set_bp(xxdebug_script *s, xxdebugscript_bp_type type, uint64_t addr, uint32_t size, int is_entry, JSVal cb, int shots)
{
    uint32_t id = 0;
    BpEntry *entry;
    if (!js_is_callable(cb)) return js_throw(s->js, "breakpoint callback is not a function");
    if (is_entry) addr = s->entry_addr;
    int selected = is_entry && s->argc > 1 && s->argv && s->argv[1] && !strncmp(s->argv[1], "--export=", 9) &&
                   (s->format == XXDEBUGSCRIPT_FORMAT_AUTO || s->format == XXDEBUGSCRIPT_FORMAT_ELF32 || s->format == XXDEBUGSCRIPT_FORMAT_ELF64);
    xxdebugscript_status status = s->target.ops->set_breakpoint(s->target.context, selected ? XXDEBUGSCRIPT_BP_ENTRY : type, addr, size, &id);
    if (selected && (status == XXDEBUGSCRIPT_E_UNSUPPORTED || status == XXDEBUGSCRIPT_E_INVALID_ARGUMENT))
        status = s->target.ops->set_breakpoint(s->target.context, type, addr, size, &id);
    if (status != XXDEBUGSCRIPT_OK)
        return js_throw(s->js, "could not set breakpoint at %llx: %s", (unsigned long long)addr, target_status_string(s, status));
    if (!(entry = bp_add(s, id, cb, shots))) {
        target_remove_breakpoint(s, id);
        return js_throw(s->js, "out of memory registering breakpoint");
    }
    entry->address = addr;
    return js_num((double)id);
}

/* ------------------------------------------------------------ DEBUGGER  */

#define S(u) ((xxdebug_script *)(u))

static JSVal dbg_get_option(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (argc != 1 || argv[0].tag != JT_STR || js_str_len(argv[0]) != strlen(js_str_data(argv[0]))) return js_throw(c, "getOption expects an option name string");
    return option_get(S(u), js_str_data(argv[0]));
}

static JSVal dbg_clear_relocations(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    s->relocation_count = 0;
    s->explicit_relocations = 1;
    s->relocations_complete = 0;
    return js_undefined();
}

static JSVal dbg_add_relocation(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    double rva, type;
    (void)self;
    if (!s->explicit_relocations || s->relocations_complete || argc < 2) return js_throw(c, "call clearRelocations before collecting a complete relocation list");
    rva = js_to_number(c, argv[0]);
    type = js_to_number(c, argv[1]);
    if (!isfinite(rva) || rva < 0 || rva > UINT32_MAX || floor(rva) != rva || !isfinite(type) || (type != 1 && type != 2 && type != 3 && type != 10 && type != 16))
        return js_throw(c, "invalid relocation RVA or type (DOS SEG16 is 16)");
    if (s->relocation_count >= 1048576u) return js_throw(c, "too many PE relocations");
    if (s->relocation_count == s->relocation_capacity) {
        size_t capacity = s->relocation_capacity ? s->relocation_capacity * 2u : 64u;
        RelocEntry *entries = (RelocEntry *)realloc(s->relocations, capacity * sizeof(*entries));
        if (!entries) return js_throw(c, "out of memory collecting PE relocations");
        s->relocations = entries;
        s->relocation_capacity = capacity;
    }
    s->relocations[s->relocation_count].rva = (uint32_t)rva;
    s->relocations[s->relocation_count].type = (uint16_t)type;
    ++s->relocation_count;
    return js_undefined();
}

static JSVal dbg_complete_relocations(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    (void)argc;
    (void)argv;
    if (!S(u)->explicit_relocations) return js_throw(c, "no explicit relocation collection is active");
    S(u)->relocations_complete = 1;
    return js_num((double)S(u)->relocation_count);
}

static JSVal dbg_relocation_count(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->relocation_count);
}

static JSVal dbg_clear_imports(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    s->import_count = 0;
    s->explicit_imports = 1;
    s->imports_complete = 0;
    return js_undefined();
}

static JSVal dbg_collect_import(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u, ImportValidation validation)
{
    xxdebug_script *s = S(u);
    ImportEntry entry;
    const char *module, *name;
    size_t module_length, name_length, i;
    double rva;
    (void)self;
    if (!s->explicit_imports || s->imports_complete) return js_throw(c, "call clearImports before collecting a complete import list");
    if (argc != 3 || argv[0].tag != JT_NUM || argv[1].tag != JT_STR || argv[2].tag != JT_STR)
        return js_throw(c, validation == IMPORT_ORIGINAL_METADATA ? "addImportFromMetadata expects an RVA, DLL basename and exact name or #ordinal strings"
                                                                  : "addImport expects an RVA, DLL basename and exact name or #ordinal strings");
    rva = js_to_number(c, argv[0]);
    module = js_str_data(argv[1]);
    name = js_str_data(argv[2]);
    module_length = js_str_len(argv[1]);
    name_length = js_str_len(argv[2]);
    if (!isfinite(rva) || rva < 0 || rva > UINT32_MAX || floor(rva) != rva || !module_length || module_length >= sizeof(entry.module) ||
        strlen(module) != module_length || !name_length || name_length >= sizeof(entry.name) || strlen(name) != name_length || !strcmp(module, ".") ||
        !strcmp(module, ".."))
        return js_throw(c, "invalid import RVA or selector length");
    memset(&entry, 0, sizeof(entry));
    entry.rva = (uint32_t)rva;
    entry.validation = validation;
    for (i = 0; i < module_length; ++i) {
        unsigned char byte = (unsigned char)module[i];
        if (byte <= 0x20 || byte >= 0x7f || byte == '/' || byte == '\\' || byte == ':' || byte == '!') return js_throw(c, "import module must be an ASCII DLL basename");
        entry.module[i] = (char)(byte >= 'A' && byte <= 'Z' ? byte + ('a' - 'A') : byte);
    }
    for (i = 0; i < name_length; ++i)
        if ((unsigned char)name[i] < 0x20 || (unsigned char)name[i] >= 0x7f || name[i] == '!')
            return js_throw(c, "import selector must be an exact ASCII name or #ordinal");
    if (name[0] == '#') {
        unsigned long ordinal;
        if (name_length < 2u || name_length > 6u) return js_throw(c, "import ordinal must be from #0 to #65535");
        for (i = 1; i < name_length; ++i)
            if (name[i] < '0' || name[i] > '9') return js_throw(c, "invalid decimal import ordinal");
        ordinal = strtoul(name + 1, NULL, 10);
        if (ordinal > UINT16_MAX) return js_throw(c, "import ordinal exceeds 16 bits");
        snprintf(entry.name, sizeof(entry.name), "#%lu", ordinal);
    } else memcpy(entry.name, name, name_length + 1u);
    for (i = 0; i < s->import_count; ++i)
        if (s->imports[i].rva == entry.rva) return js_throw(c, "duplicate import RVA");
    if (s->import_count >= REB_MAX_IMPORT_SLOTS) return js_throw(c, "IMPORT_SLOT_LIMIT=%u exceeded at module %s, IAT/descriptor RVA 0x%x", REB_MAX_IMPORT_SLOTS, module,
                                                               (unsigned)entry.rva);
    if (s->import_count == s->import_capacity) {
        size_t capacity = s->import_capacity ? s->import_capacity * 2u : 64u;
        ImportEntry *entries;
        if (capacity > REB_MAX_IMPORT_SLOTS) capacity = REB_MAX_IMPORT_SLOTS;
        if (capacity <= s->import_capacity || capacity > SIZE_MAX / sizeof(*entries)) return js_throw(c, "out of memory collecting PE imports");
        entries = (ImportEntry *)realloc(s->imports, capacity * sizeof(*entries));
        if (!entries) return js_throw(c, "out of memory collecting PE imports");
        s->imports = entries;
        s->import_capacity = capacity;
    }
    s->imports[s->import_count++] = entry;
    return js_undefined();
}

static JSVal dbg_add_import(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    return dbg_collect_import(c, self, argc, argv, u, IMPORT_LIVE_EXPORT);
}

static JSVal dbg_add_import_from_metadata(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    return dbg_collect_import(c, self, argc, argv, u, IMPORT_ORIGINAL_METADATA);
}

static JSVal dbg_complete_imports(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    (void)argc;
    (void)argv;
    if (!S(u)->explicit_imports) return js_throw(c, "no explicit import collection is active");
    S(u)->imports_complete = 1;
    return js_num((double)S(u)->import_count);
}

static JSVal dbg_create(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (!S(u)->target.ops) return js_throw(c, "DEBUGGER.create requires a debugger target");
    if (argc < 1 || !js_is_callable(argv[0])) return js_throw(c, "DEBUGGER.create expects a function");
    if (!js_is_undefined(S(u)->create_cb)) js_release(c, S(u)->create_cb);
    S(u)->create_cb = js_dup(argv[0]);
    S(u)->wants_debug = 1;
    return js_undefined();
}
/* "auto" keeps what the caller chose, by default what Windows does. */
static JSVal dbg_set_windows_dep(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    const char *mode = argc == 1 && argv[0].tag == JT_STR ? js_str_data(argv[0]) : "";
    uint32_t flag;
    (void)self;
    if (!strcmp(mode, "auto")) flag = 0u;
    else if (!strcmp(mode, "off")) flag = XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF;
    else if (!strcmp(mode, "on")) flag = XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON;
    else return js_throw(c, "setWindowsDep expects \"auto\", \"off\" or \"on\"");
    if (s->launched) return js_throw(c, "setWindowsDep must be called before the program starts");
    if (flag) s->flags = (s->flags & ~(XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_OFF | XXDEBUGSCRIPT_LAUNCH_WINDOWS_DEP_ON)) | flag;
    return js_undefined();
}
static JSVal dbg_on_step(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (!js_is_undefined(S(u)->step_cb)) js_release(c, S(u)->step_cb);
    S(u)->step_cb = (argc > 0 && js_is_callable(argv[0])) ? js_dup(argv[0]) : js_undefined();
    return js_undefined();
}
static JSVal dbg_on_input(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    (void)self;
    if (!js_is_undefined(s->input_cb)) js_release(c, s->input_cb);
    s->input_cb = (argc && js_is_callable(argv[0])) ? js_dup(argv[0]) : js_undefined();
    return js_undefined();
}

static JSVal dbg_on_exit(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (!js_is_undefined(S(u)->exit_cb)) js_release(c, S(u)->exit_cb);
    S(u)->exit_cb = (argc > 0 && js_is_callable(argv[0])) ? js_dup(argv[0]) : js_undefined();
    return js_undefined();
}
static JSVal dbg_exit_code(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c; (void)self; (void)argc; (void)argv;
    return S(u)->exited ? js_int(S(u)->exit_code) : js_undefined();
}
static JSVal dbg_on_output(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    (void)self;
    if (!js_is_undefined(s->output_cb)) js_release(c, s->output_cb);
    s->output_cb = (argc > 0 && js_is_callable(argv[0])) ? js_dup(argv[0]) : js_undefined();
    if (!js_is_undefined(s->output_cb)) s->flags |= XXDEBUGSCRIPT_LAUNCH_CAPTURE_OUTPUT;
    return js_undefined();
}
static JSVal dbg_set_entry(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_SOFTWARE, 0, 1, 1, argc > 0 ? argv[0] : js_undefined(), arg_int(c, argc, argv, 1, 1));
}
static JSVal dbg_set_bp(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_SOFTWARE, arg_u64(c, argc, argv, 0), 1, 0, argc > 1 ? argv[1] : js_undefined(), arg_int(c, argc, argv, 2, 0));
}
static JSVal dbg_set_written_skip(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t start, size;
    (void)self;
    start = arg_u64(c, argc, argv, 0);
    size = arg_u64(c, argc, argv, 1);
    xxdebugscript_status status;
    if (!s->target.ops->set_execute_written_skip) return js_throw(c, "setWrittenExecSkip: unsupported operation");
    status = s->target.ops->set_execute_written_skip(s->target.context, start, size > start ? size : start);
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "setWrittenExecSkip: %s", target_status_string(s, status));
    return js_undefined();
}

static JSVal dbg_reset_written_pages(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    xxdebugscript_status status;
    if (!s->target.ops->reset_written_pages) return js_throw(c, "resetWrittenPages: unsupported operation");
    status = s->target.ops->reset_written_pages(s->target.context);
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "resetWrittenPages: %s", target_status_string(s, status));
    return js_undefined();
}

static JSVal dbg_set_instruction_limit(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    double value;
    xxdebugscript_status status;
    (void)self;
    if (argc != 1 || argv[0].tag != JT_NUM) return js_throw(c, "setInstructionLimit expects a nonnegative integer");
    value = js_to_number(c, argv[0]);
    if (!isfinite(value) || value < 0.0 || value > 9007199254740991.0 || floor(value) != value)
        return js_throw(c, "setInstructionLimit expects a nonnegative integer");
    if (!s->target.ops->set_instruction_limit) return js_throw(c, "setInstructionLimit: unsupported operation");
    status = s->target.ops->set_instruction_limit(s->target.context, (uint64_t)value);
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "setInstructionLimit: %s", target_status_string(s, status));
    return js_undefined();
}

static JSVal dbg_set_written_exec(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    if (argc < 1 || !js_is_callable(argv[0])) return js_throw(c, "setWrittenExecBreakpoint expects a callback and an optional shot count");
    return set_bp(S(u), XXDEBUGSCRIPT_BP_EXECUTE_WRITTEN, 0, 1, 0, argv[0], arg_int(c, argc, argv, 1, 0));
}

static JSVal dbg_set_bp_once(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_SOFTWARE, arg_u64(c, argc, argv, 0), 1, 0, argc > 1 ? argv[1] : js_undefined(), 1);
}
static xxdebugscript_status resolve_api(xxdebug_script *s, JSVal name, uint64_t *address)
{
    const char *text, *bang;
    char module[0x101];
    size_t length;
    *address = 0;
    if (name.tag != JT_STR || !(length = js_str_len(name)) || length > 0x500 || length != strlen(text = js_str_data(name)) || !(bang = strchr(text, '!')) ||
        bang == text || !bang[1] || strchr(bang + 1, '!') || (size_t)(bang - text) > 0x100)
        return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    memcpy(module, text, (size_t)(bang - text));
    module[bang - text] = 0;
    if (!s->target.ops->resolve_symbol) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    return s->target.ops->resolve_symbol(s->target.context, module, bang + 1, address);
}
/* Entry arguments and callback-return resume rules for each supported guest
 * ABI. Keeping this separate from breakpoint dispatch preserves nested-call
 * and breakpoint-lifetime behavior across architectures. */
static int api_hook_abi_for_mode(xxdebugscript_mode mode, ApiHookAbi *abi)
{
    ApiHookAbi value;
    unsigned i;
    memset(&value, 0, sizeof(value));
    value.return_gpr = UINT32_MAX;
    switch (mode) {
        case XXDEBUGSCRIPT_MODE_X86_32:
            value.width = 4;
            value.return_on_stack = 1;
            value.selectable_convention = 1;
            value.callee_pops_args = 1;
            value.stack_arg_offset = 4;
            break;
        case XXDEBUGSCRIPT_MODE_X86_64:
            value.width = 8;
            value.register_count = 4;
            value.return_on_stack = 1;
            value.selectable_convention = 1;
            value.stack_arg_offset = 0x28;
            value.argument_gprs[0] = 1;
            value.argument_gprs[1] = 2;
            value.argument_gprs[2] = 8;
            value.argument_gprs[3] = 9;
            break;
        case XXDEBUGSCRIPT_MODE_ARM_A32:
        case XXDEBUGSCRIPT_MODE_ARM_T32:
            value.width = 4;
            value.register_count = 4;
            value.return_gpr = 14;
            break;
        case XXDEBUGSCRIPT_MODE_ARM64:
            value.width = 8;
            value.register_count = 8;
            value.return_gpr = 30;
            break;
        default: return 0;
    }
    if (mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32 || mode == XXDEBUGSCRIPT_MODE_ARM64)
        for (i = 0; i < value.register_count; ++i) value.argument_gprs[i] = (uint8_t)i;
    *abi = value;
    return 1;
}

static JSVal dbg_resolve_api(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t address;
    xxdebugscript_status status;
    (void)self;
    if (argc != 1) return js_throw(c, "resolveApi expects module!Export");
    status = resolve_api(S(u), argv[0], &address);
    if (status == XXDEBUGSCRIPT_E_NOT_FOUND) return js_null();
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "resolveApi: %s", target_status_string(S(u), status));
    if (address > UINT64_C(0x1fffffffffffff)) return js_throw(c, "API address exceeds exact script integer range");
    return js_num((double)address);
}
static int api_address_in_use(xxdebug_script *s, uint64_t address)
{
    int i;
    for (i = 0; i < s->bp_count; ++i)
        if (s->bps[i].used && s->bps[i].address == address) return 1;
    return 0;
}
static JSVal dbg_set_api_bp(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t address, shots = 0;
    xxdebugscript_status status;
    (void)self;
    if (argc < 2 || argc > 3 || !js_is_callable(argv[1]) || (argc == 3 && !buffer_argument(argc, argv, 2, INT_MAX, &shots)))
        return js_throw(c, "setApiBreakpoint expects module!Export, callback and optional shot count");
    status = resolve_api(S(u), argv[0], &address);
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "setApiBreakpoint: %s", target_status_string(S(u), status));
    if (api_address_in_use(S(u), address)) return js_throw(c, "API address already has a breakpoint; remove it before replacing it");
    return set_bp(S(u), XXDEBUGSCRIPT_BP_SOFTWARE, address, 1, 0, argv[1], (int)shots);
}
static JSVal dbg_hook_api(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t address, count;
    xxdebugscript_mode mode;
    xxdebugscript_status status;
    JSVal result;
    BpEntry *entry;
    ApiHookAbi abi;
    int is_cdecl = 0;
    char *name;
    (void)self;
    if (argc < 3 || argc > 4 || !buffer_argument(argc, argv, 1, 0x40, &count) || !js_is_callable(argv[2]))
        return js_throw(c, "hookApi expects module!Export, argument count, callback and optional calling convention");
    if (argc == 4) {
        if (argv[3].tag != JT_STR || js_str_len(argv[3]) != strlen(js_str_data(argv[3]))) return js_throw(c, "hookApi calling convention must be winapi or cdecl");
        if (!strcmp(js_str_data(argv[3]), "cdecl")) is_cdecl = 1;
        else if (strcmp(js_str_data(argv[3]), "winapi")) return js_throw(c, "hookApi calling convention must be winapi or cdecl");
    }
    if (target_get_mode(s, &mode) != XXDEBUGSCRIPT_OK || !api_hook_abi_for_mode(mode, &abi))
        return js_throw(c, "hookApi supports Windows x86/x64 and ARM32/AArch64 AAPCS calling conventions");
    if (argc == 4 && !abi.selectable_convention)
        return js_throw(c, "hookApi ARM32/AArch64 use AAPCS; winapi/cdecl selectors are x86-only");
    status = resolve_api(s, argv[0], &address);
    if (status != XXDEBUGSCRIPT_OK) return js_throw(c, "hookApi: %s", target_status_string(s, status));
    if (api_address_in_use(s, address)) return js_throw(c, "API address already has a breakpoint; remove it before replacing it");
    name = strdup(js_str_data(argv[0]));
    if (!name) return js_throw(c, "out of memory registering API hook");
    result = set_bp(s, XXDEBUGSCRIPT_BP_SOFTWARE, address, 1, 0, argv[2], 0);
    if (js_has_exception(c)) {
        free(name);
        return result;
    }
    entry = bp_find(s, (uint32_t)js_to_number(c, result));
    if (!entry) {
        free(name);
        return js_throw(c, "API hook registration failed");
    }
    entry->api_name = name;
    entry->api_argc = (unsigned)count;
    entry->api_hook = 1;
    entry->api_cdecl = is_cdecl;
    return result;
}
static JSVal dbg_set_hw(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_HW_EXECUTE, arg_u64(c, argc, argv, 0), (uint32_t)arg_int(c, argc, argv, 3, 1), 0, argc > 1 ? argv[1] : js_undefined(), arg_int(c, argc, argv, 2, 0));
}
static JSVal dbg_write_watch(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_HW_WRITE, arg_u64(c, argc, argv, 0), (uint32_t)arg_int(c, argc, argv, 1, 1), 0, argc > 2 ? argv[2] : js_undefined(),
                  arg_int(c, argc, argv, 3, 0));
}
static JSVal dbg_access_watch(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return set_bp(S(u), XXDEBUGSCRIPT_BP_HW_ACCESS, arg_u64(c, argc, argv, 0), (uint32_t)arg_int(c, argc, argv, 1, 1), 0, argc > 2 ? argv[2] : js_undefined(),
                  arg_int(c, argc, argv, 3, 0));
}

static JSVal dbg_remove_bp(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t value;
    uint32_t id;
    BpEntry *e;
    (void)self;
    if (argc != 1 || !buffer_argument(argc, argv, 0, UINT32_MAX, &value) || !value) return js_bool(0);
    id = (uint32_t)value;
    e = bp_find(S(u), id);
    if (e) {
        if (target_remove_breakpoint(S(u), id) != XXDEBUGSCRIPT_OK) return js_bool(0);
        js_release(c, e->cb);
        free(e->api_name);
        e->api_name = NULL;
        e->used = 0;
        return js_bool(1);
    }
    return js_bool(0);
}

#define WRITER(name, width)                                                                                       \
    static JSVal name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)                                       \
    {                                                                                                             \
        uint64_t a = arg_u64(c, argc, argv, 0);                                                                   \
        uint64_t v = arg_u64(c, argc, argv, 1);                                                                   \
        uint8_t b[8];                                                                                             \
        size_t done = 0;                                                                                          \
        int i;                                                                                                    \
        (void)self;                                                                                               \
        int big = script_big_endian(S(u));                                                                        \
        for (i = 0; i < (width); i++) b[big ? (width) - 1 - i : i] = (uint8_t)(v >> (i * 8)); \
        return js_bool(target_write(S(u), a, b, (width), &done) == XXDEBUGSCRIPT_OK && done == (width));          \
    }
WRITER(dbg_wu8, 1)
WRITER(dbg_wu16, 2)
WRITER(dbg_wu32, 4)
WRITER(dbg_wu64, 8)

static JSVal dbg_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t a = arg_u64(c, argc, argv, 0);
    size_t n = (size_t)arg_int(c, argc, argv, 1, 0);
    uint8_t *buf;
    size_t got = 0;
    int idx;
    (void)self;
    if (n == 0) return js_null();
    buf = (uint8_t *)malloc(n);
    if (!buf) return js_null();
    if (target_read(S(u), a, buf, n, &got) != XXDEBUGSCRIPT_OK || got == 0) {
        free(buf);
        return js_null();
    }
    idx = dump_add(S(u), buf, got, 0, a);
    return make_dumper(S(u), idx, 0);
}

/* Keep all 64 bits when the script engine represents numbers as doubles. */
static JSVal script_hex(JSCtx *c, uint64_t value, size_t width)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[18] = {'0', 'x'};
    size_t length = 2 + width * 2;
    for (size_t i = length; i > 2; value >>= 4) text[--i] = digits[value & 15];
    return js_strn(c, text, length);
}

static int exact_address(JSVal arg, uint64_t *address)
{
    if (arg.tag == JT_NUM) return buffer_argument(1, &arg, 0, UINT64_C(9007199254740991), address);
    if (arg.tag != JT_STR) return 0;
    const char *text = js_str_data(arg);
    size_t length = js_str_len(arg);
    if (length < 3 || length > 18 || text[0] != '0' || (text[1] != 'x' && text[1] != 'X')) return 0;
    uint64_t value = 0;
    for (size_t i = 2; i < length; ++i) {
        unsigned digit, mask;
        if (!sig_nibble(text[i], &digit, &mask) || mask != 15) return 0;
        value = (value << 4) | digit;
    }
    *address = value;
    return 1;
}

static size_t mode_pointer_size(xxdebugscript_mode mode)
{
    if (mode == XXDEBUGSCRIPT_MODE_CIL32 || mode == XXDEBUGSCRIPT_MODE_DALVIK) return 4;
    if (mode == XXDEBUGSCRIPT_MODE_CIL64) return 8;
    if (xxdebugscript_mode_is_8bit(mode)) return 2;
    /* Preserve the existing script ABI for 16/32-bit x86 targets. */
    if (mode == XXDEBUGSCRIPT_MODE_X86_16 || mode == XXDEBUGSCRIPT_MODE_X86_32 || mode == XXDEBUGSCRIPT_MODE_ARM_A32 || mode == XXDEBUGSCRIPT_MODE_ARM_T32 ||
        mode == XXDEBUGSCRIPT_MODE_MIPS32 || mode == XXDEBUGSCRIPT_MODE_MIPS32_BE || mode == XXDEBUGSCRIPT_MODE_RISCV32 || mode == XXDEBUGSCRIPT_MODE_M68K ||
        mode == XXDEBUGSCRIPT_MODE_SPU || mode == XXDEBUGSCRIPT_MODE_SPARC32 || mode == XXDEBUGSCRIPT_MODE_PPC32_BE || mode == XXDEBUGSCRIPT_MODE_PPC32_LE)
        return 4;
    if (mode == XXDEBUGSCRIPT_MODE_X86_64 || mode == XXDEBUGSCRIPT_MODE_ARM64 || mode == XXDEBUGSCRIPT_MODE_ARM64E ||
        mode == XXDEBUGSCRIPT_MODE_MIPS64 || mode == XXDEBUGSCRIPT_MODE_MIPS64_BE || mode == XXDEBUGSCRIPT_MODE_RISCV64 ||
        mode == XXDEBUGSCRIPT_MODE_IA64 || mode == XXDEBUGSCRIPT_MODE_SPARC64 || mode == XXDEBUGSCRIPT_MODE_PPC64_BE || mode == XXDEBUGSCRIPT_MODE_PPC64_LE)
        return 8;
    return 0;
}

/* Keep decimal address strings accepted by numeric reads and symbolName without passing
 * them through a JS number. regHex and readPointerHex use the hex path. */
static int read_address(JSVal arg, uint64_t *address)
{
    if (exact_address(arg, address)) return 1;
    if (arg.tag != JT_STR || !js_str_len(arg)) return 0;
    const char *text = js_str_data(arg);
    uint64_t value = 0;
    for (size_t i = 0; i < js_str_len(arg); ++i) {
        unsigned digit = (unsigned)(text[i] - '0');
        if (digit > 9 || value > (UINT64_MAX - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    *address = value;
    return 1;
}

static int read_scalar(xxdebug_script *s, uint64_t address, size_t width, int big, uint64_t *value)
{
    uint8_t bytes[8];
    size_t got = 0;
    if (!width || width > sizeof(bytes) || address > UINT64_MAX - (width - 1) ||
        target_read(s, address, bytes, width, &got) != XXDEBUGSCRIPT_OK || got != width)
        return 0;
    uint64_t result = 0;
    for (size_t i = 0; i < width; ++i) result = (result << 8) | bytes[big ? i : width - 1 - i];
    *value = result;
    return 1;
}

static JSVal read_number(xxdebug_script *s, int argc, JSVal *argv, size_t width)
{
    uint64_t address, value;
    if (!argc || !read_address(argv[0], &address) ||
        !read_scalar(s, address, width, script_big_endian(s), &value))
        return js_num(0.0);
    return js_num((double)value);
}

static JSVal dbg_ru8(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    return read_number(S(u), argc, argv, 1);
}

static JSVal dbg_ru16(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    return read_number(S(u), argc, argv, 2);
}

static JSVal dbg_ru32(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    return read_number(S(u), argc, argv, 4);
}

static JSVal dbg_ru64(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    return read_number(S(u), argc, argv, 8);
}

/* A zero width requests the script ABI's pointer size. Do not round an
 * address through double or turn an incomplete read into a valid zero. */
static JSVal read_hex(JSCtx *c, xxdebug_script *s, int argc, JSVal *argv, size_t width)
{
    uint64_t address, value = 0;
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    if (argc != 1 || !exact_address(argv[0], &address) ||
        target_get_mode(s, &mode) != XXDEBUGSCRIPT_OK || mode == XXDEBUGSCRIPT_MODE_UNKNOWN)
        return js_null();
    if (!width) width = mode_pointer_size(mode);
    if (!read_scalar(s, address, width, mode_big_endian(mode), &value)) return js_null();
    return script_hex(c, value, width);
}

static JSVal dbg_read_u8_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return read_hex(c, S(u), argc, argv, 1);
}

static JSVal dbg_read_u16_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return read_hex(c, S(u), argc, argv, 2);
}

static JSVal dbg_read_u32_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return read_hex(c, S(u), argc, argv, 4);
}

static JSVal dbg_read_u64_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return read_hex(c, S(u), argc, argv, 8);
}

static JSVal dbg_read_pointer_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)self;
    return read_hex(c, S(u), argc, argv, 0);
}

static JSVal dbg_cil_slot_type(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_mode mode;
    const char *type = NULL;
    uint64_t ignored;
    (void)self;
    if (argc != 1 || argv[0].tag != JT_STR || js_str_len(argv[0]) != strlen(js_str_data(argv[0])) ||
        target_get_mode(S(u), &mode) != XXDEBUGSCRIPT_OK || (mode != XXDEBUGSCRIPT_MODE_CIL32 && mode != XXDEBUGSCRIPT_MODE_CIL64) ||
        !managed_value(S(u), js_str_data(argv[0]), &ignored, &type) || !type) return js_null();
    return js_str(c, type);
}

static JSVal dbg_reg_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t value;
    (void)self;
    if (argc != 1 || argv[0].tag != JT_STR || js_str_len(argv[0]) != strlen(js_str_data(argv[0])) ||
        !reg_get(S(u), js_str_data(argv[0]), &value)) return js_null();
    return script_hex(c, value, 8);
}

static JSVal dbg_reg(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *name;
    uint64_t v = 0;
    int ok;
    (void)self;
    if (argc < 1) return js_num(0.0);
    name = js_to_cstr(c, argv[0]);
    ok = reg_get(S(u), name, &v);
    free(name);
    return ok ? js_num((double)v) : js_num(0.0);
}
static JSVal dbg_set_reg(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *name;
    int ok;
    (void)self;
    if (argc < 2) return js_bool(0);
    name = js_to_cstr(c, argv[0]);
    ok = reg_set(S(u), name, arg_u64(c, argc, argv, 1));
    free(name);
    return js_bool(ok);
}
void xxdebug_script_set_decoder(xxdebug_script *script, xxdebug_script_decode_fn decoder, void *context)
{
    if (!script) return;
    script->decoder = decoder;
    script->decoder_context = context;
}

static JSVal dbg_instruction(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    xxdebugscript_registers regs;
    char text[512] = {0};
    (void)self;
    (void)argc;
    (void)argv;
    if (!s->decoder) return js_throw(c, "instruction() requires a decoder (CXDebugger --script FILE --xxdebug)");
    if (s->exited || target_get_registers(s, &regs) != XXDEBUGSCRIPT_OK) return js_null();
    uint32_t size = s->decoder(s->decoder_context, regs.pc, text, sizeof(text));
    text[sizeof(text) - 1] = 0;
    const char *start = text + strspn(text, " \t");
    if (!size || !*start) return js_null();
    JSVal result = js_new_object(c);
    js_set(c, result, "pc", script_hex(c, regs.pc, 8));
    js_set(c, result, "size", js_num((double)size));
    js_set(c, result, "text", js_str(c, start));
    js_set(c, result, "synthetic", js_bool(start[0] == '<'));
    js_set(c, result, "mnemonic", js_strn(c, start, strcspn(start, " \t\r\n")));
    return result;
}

static JSVal dbg_ip(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t v = 0;
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    reg_get(S(u), "pc", &v);
    return js_num((double)v);
}
static JSVal dbg_byte_order(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    (void)self;
    (void)argc;
    (void)argv;
    if (target_get_mode(S(u), &mode) != XXDEBUGSCRIPT_OK || mode == XXDEBUGSCRIPT_MODE_UNKNOWN)
        return js_str(c, "unknown");
    return js_str(c, mode_big_endian(mode) ? "big" : "little");
}

static JSVal dbg_pointer_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_mode mode = XXDEBUGSCRIPT_MODE_UNKNOWN;
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    if (target_get_mode(S(u), &mode) != XXDEBUGSCRIPT_OK) return js_num(0.0);
    return js_num((double)mode_pointer_size(mode));
}
static JSVal dbg_image_base(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)(S(u)->image_base ? S(u)->image_base : S(u)->pe.image_base));
}
static JSVal dbg_dump(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t base = arg_u64(c, argc, argv, 0);
    uint64_t size = arg_u64(c, argc, argv, 1);
    uint8_t *buf;
    size_t got = 0;
    int idx;
    (void)self;
    if (base == 0 && size == 0) {
        base = s->image_base;
        size = 0;
        /* whole image: use SizeOfImage from the optional header in memory */
        {
            uint8_t oh[4];
            size_t r = 0;
            uint32_t nt = s->pe.nt_offset;
            if (nt && target_read(s, base + nt + 24 + 56, oh, 4, &r) == XXDEBUGSCRIPT_OK && r == 4) size = rd32(oh);
        }
    }
    if (size == 0 || size > 256u * 1024u * 1024u) return js_null();
    buf = (uint8_t *)malloc((size_t)size);
    if (!buf) return js_null();
    if (target_read(s, base, buf, (size_t)size, &got) != XXDEBUGSCRIPT_OK || got == 0) {
        free(buf);
        return js_null();
    }
    idx = dump_add(s, buf, got, 0, base);
    return make_dumper(s, idx, 0);
}
static JSVal dbg_dump_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t oep;
    size_t out = 0;
    uint8_t *buf;
    int idx;
    (void)self;
    if (argc > 0 && !js_is_undefined(argv[0])) oep = arg_u64(c, argc, argv, 0);
    else reg_get(s, "pc", &oep);
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    uint64_t start = s->telemetry ? xxds_now_ns() : 0;
#endif
    buf = rebuild_pe(s, oep, argc > 1 && !js_is_undefined(argv[1]) ? arg_u64(c, argc, argv, 1) : 0, argc > 2 && !js_is_undefined(argv[2]) ? arg_u64(c, argc, argv, 2) : 0,
                     &out);
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    if (s->telemetry) report_dump(s->telemetry, "rebuild", xxds_elapsed_ns(start), buf, buf ? out : 0);
#endif
    if (!buf || out == 0) {
        if (js_has_exception(c)) return js_undefined();
        return js_throw(c, "dumpAndRebuildAsPE failed");
    }
    idx = dump_add(s, buf, out, 1, 0);
    return make_dumper(s, idx, 1);
}
static JSVal dbg_dump_elf(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t header = s->image_base, oep = 0;
    uint8_t *buffer;
    size_t size = 0;
    const char *error = "ELF rebuild failed";
    int i, index;
    (void)self;
    for (i = 0; i < argc && i < 2; ++i) {
        double value;
        if (js_is_undefined(argv[i])) continue;
        value = js_to_number(c, argv[i]);
        if (!isfinite(value) || value < 0 || value > 9007199254740991.0 || floor(value) != value) return js_throw(c, "invalid ELF rebuild address");
    }
    if (argc > 0 && !js_is_undefined(argv[0])) header = arg_u64(c, argc, argv, 0);
    if (argc > 1 && !js_is_undefined(argv[1])) oep = arg_u64(c, argc, argv, 1);
    else if (!reg_get(s, "pc", &oep)) return js_throw(c, "cannot read the stopped ELF entry point");
    buffer = rebuild_elf(s, header, oep, &size, &error);
    if (!buffer) return js_throw(c, "%s", error);
    index = dump_add(s, buffer, size, 0, header);
    return make_dumper(s, index, 0);
}
/* Rebuild a little-endian Mach-O executable from its mapped segments. The
 * header and load commands are read at `header`; each segment's file-backed
 * bytes are copied from memory to their file offsets. The segment with file
 * offset zero must contain `header`, and its distance gives the slide. */
static uint8_t *rebuild_macho(xxdebug_script *s, uint64_t header, size_t *out, const char **error)
{
    const uint64_t limit = 256u * 1024u * 1024u;
    uint8_t mh[32], *commands = NULL, *file = NULL;
    uint64_t file_size = 0, preferred = UINT64_MAX, slide;
    uint32_t magic, count, command_size, i;
    size_t header_size, offset;
    int is64;
    const char *failure = "invalid or unreadable Mach-O header";
#define MACHO_FAIL(message)  \
    do {                     \
        failure = (message); \
        goto failed;         \
    } while (0)
    *out = 0;
    if (!read_exact(s, header, mh, 28)) goto failed;
    magic = rd32(mh);
    if (magic != UINT32_C(0xfeedface) && magic != UINT32_C(0xfeedfacf)) goto failed;
    is64 = magic == UINT32_C(0xfeedfacf);
    header_size = is64 ? 32u : 28u;
    if (rd32(mh + 12) != 2u) MACHO_FAIL("Mach-O rebuild requires MH_EXECUTE");
    count = rd32(mh + 16);
    command_size = rd32(mh + 20);
    if (!count || command_size > 1024u * 1024u || count > command_size / 8u) MACHO_FAIL("invalid Mach-O load-command table");
    commands = (uint8_t *)malloc(header_size + command_size);
    if (!commands) MACHO_FAIL("out of memory reading Mach-O load commands");
    if (!read_exact(s, header, commands, header_size + command_size)) MACHO_FAIL("cannot read the Mach-O load commands");
    for (offset = header_size, i = 0; i < count; ++i) {
        uint32_t command, length;
        uint64_t address, file_offset, bytes, memory;
        if (header_size + command_size - offset < 8u) MACHO_FAIL("truncated Mach-O load command");
        command = rd32(commands + offset);
        length = rd32(commands + offset + 4);
        if (length < 8u || length > header_size + command_size - offset) MACHO_FAIL("invalid Mach-O load-command size");
        if (command == (is64 ? 0x19u : 0x1u)) {
            if (length < (is64 ? 72u : 56u)) MACHO_FAIL("short Mach-O segment command");
            address = is64 ? rd64(commands + offset + 24) : rd32(commands + offset + 24);
            memory = is64 ? rd64(commands + offset + 32) : rd32(commands + offset + 28);
            file_offset = is64 ? rd64(commands + offset + 40) : rd32(commands + offset + 32);
            bytes = is64 ? rd64(commands + offset + 48) : rd32(commands + offset + 36);
            if (bytes > memory || file_offset > limit || bytes > limit - file_offset) MACHO_FAIL("invalid Mach-O segment bounds");
            if (bytes && !file_offset) {
                if (preferred != UINT64_MAX) MACHO_FAIL("several Mach-O segments map the header");
                preferred = address;
            }
            if (bytes && file_offset + bytes > file_size) file_size = file_offset + bytes;
        } else if (command == (is64 ? 0x1u : 0x19u)) MACHO_FAIL("mixed 32/64-bit Mach-O segment commands");
        offset += length;
    }
    if (preferred == UINT64_MAX || file_size < header_size + command_size) MACHO_FAIL("no Mach-O segment maps the header and load commands");
    slide = header - preferred;
    file = (uint8_t *)calloc(1, (size_t)file_size);
    if (!file) MACHO_FAIL("out of memory rebuilding the Mach-O file");
    for (offset = header_size, i = 0; i < count; ++i) {
        uint32_t command = rd32(commands + offset), length = rd32(commands + offset + 4);
        if (command == (is64 ? 0x19u : 0x1u)) {
            uint64_t address = (is64 ? rd64(commands + offset + 24) : rd32(commands + offset + 24)) + slide;
            uint64_t file_offset = is64 ? rd64(commands + offset + 40) : rd32(commands + offset + 32);
            uint64_t bytes = is64 ? rd64(commands + offset + 48) : rd32(commands + offset + 36);
            if (bytes && !read_exact(s, address, file + file_offset, (size_t)bytes)) MACHO_FAIL("cannot read a mapped Mach-O segment");
        }
        offset += length;
    }
    free(commands);
    *out = (size_t)file_size;
    return file;
failed:
    free(commands);
    free(file);
    *error = failure;
    return NULL;
#undef MACHO_FAIL
}
static JSVal dbg_dump_macho(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint64_t header = s->image_base;
    uint8_t *buffer;
    size_t size = 0;
    const char *error = "Mach-O rebuild failed";
    int index;
    (void)self;
    if (argc > 0 && !js_is_undefined(argv[0])) {
        double value = js_to_number(c, argv[0]);
        if (!isfinite(value) || value < 0 || value > 9007199254740991.0 || floor(value) != value) return js_throw(c, "invalid Mach-O rebuild address");
        header = (uint64_t)value;
    }
    buffer = rebuild_macho(s, header, &size, &error);
    if (!buffer) return js_throw(c, "%s", error);
    index = dump_add(s, buffer, size, 0, header);
    return make_dumper(s, index, 0);
}
static JSVal dbg_dump_mz(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    double values[4];
    uint8_t *buffer;
    size_t size = 0;
    const char *error = "DOS MZ rebuild failed";
    int i, index;
    (void)self;
    if (argc != 4) return js_throw(c, "dumpAndRebuildAsMZ expects loadSegment,imageSize,minAlloc,maxAlloc");
    for (i = 0; i < 4; ++i) {
        values[i] = js_to_number(c, argv[i]);
        if (argv[i].tag != JT_NUM || !isfinite(values[i]) || floor(values[i]) != values[i] || values[i] < 0 || values[i] > (i == 1 ? 0xa0000 : 0xffff))
            return js_throw(c, "invalid DOS MZ rebuild argument");
    }
    buffer = rebuild_mz(s, (uint32_t)values[0], (uint32_t)values[1], (uint16_t)values[2], (uint16_t)values[3], &size, &error);
    if (!buffer) {
        if (js_has_exception(c)) return js_undefined();
        return js_throw(c, "%s", error);
    }
    index = dump_add(s, buffer, size, 0, (uint64_t)values[0] << 4);
    return make_dumper(s, index, 0);
}

static JSVal dbg_step(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 1;
    return js_undefined();
}
static JSVal dbg_cont(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 0;
    return js_undefined();
}
static JSVal dbg_stop(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    S(u)->pending_resume = 2;
    S(u)->stop = 1;
    return js_undefined();
}
static JSVal dbg_symbol_name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t a;
    const char *n, *separator;
    int qualified = 0;
    (void)self;
    if (argc > 1) {
        if (argv[1].tag != JT_BOOL) return js_throw(c, "symbolName qualified flag must be a boolean");
        qualified = argv[1].u.b;
    }
    if (argc < 1 || !read_address(argv[0], &a)) return js_null();
    n = target_symbol_name(S(u), a);
    separator = n ? strrchr(n, '!') : NULL;
    if (!qualified && separator && separator[1]) n = separator + 1;
    return n ? js_str(c, n) : js_null();
}
static JSVal dbg_find_signature(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    char *sig;
    uint64_t start, size, found = 0;
    xxdebugscript_status st;
    (void)self;
    if (argc < 1) return js_null();
    sig = js_to_cstr(c, argv[0]);
    if (argc >= 3 && !js_is_undefined(argv[1]) && !js_is_undefined(argv[2])) {
        start = arg_u64(c, argc, argv, 1);
        size = arg_u64(c, argc, argv, 2);
    } else {
        /* Default: the whole main image. */
        uint64_t base = s->image_base ? s->image_base : s->pe.image_base;
        uint32_t nt = s->pe.nt_offset;
        uint8_t oh[4];
        size_t r = 0;
        start = base;
        size = 0x100000u;
        if (nt && target_read(s, base + nt + 24 + 56, oh, 4, &r) == XXDEBUGSCRIPT_OK && r == 4) {
            size = (uint32_t)oh[0] | ((uint32_t)oh[1] << 8) | ((uint32_t)oh[2] << 16) | ((uint32_t)oh[3] << 24);
        }
    }
    st = target_find_signature(s, start, size, sig, &found);
    free(sig);
    return st == XXDEBUGSCRIPT_OK ? js_num((double)found) : js_null();
}
static JSVal dbg_log(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char *t;
    (void)self;
    (void)u;
    if (argc < 1) return js_undefined();
    t = js_to_cstr(c, argv[0]);
    printf("%s\n", t);
    fflush(stdout);
    free(t);
    return js_undefined();
}

/* ------------------------------------------------------------ PE object  */

static JSVal pe_is_section(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    PeView *pe = &S(u)->pe;
    char *name;
    int i, found = 0;
    (void)self;
    if (argc < 1) return js_bool(0);
    name = js_to_cstr(c, argv[0]);
    for (i = 0; i < pe->section_count; i++)
        if (!strcmp(pe->sections[i].name, name)) {
            found = 1;
            break;
        }
    free(name);
    return js_bool(found);
}
static JSVal pe_num_sections(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.section_count);
}
static JSVal pe_section_name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    int i = arg_int(c, argc, argv, 0, -1);
    (void)self;
    if (i < 0 || i >= S(u)->pe.section_count) return js_str(c, "");
    return js_str(c, S(u)->pe.sections[i].name);
}
static JSVal pe_is_pe(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_bool(S(u)->pe.is_pe);
}
static JSVal pe_machine(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.machine);
}
static JSVal pe_entry(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.entry_rva);
}
static JSVal pe_base(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->pe.image_base);
}
static JSVal bin_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    return js_num((double)S(u)->file_size);
}
static JSVal bin_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    size_t off = (size_t)arg_u64(c, argc, argv, 0);
    (void)self;
    if (off >= s->file_size) return js_num(0.0);
    return js_num((double)s->file[off]);
}
static JSVal bin_copy(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = S(u);
    uint8_t *bytes = NULL;
    int index;
    (void)c;
    (void)self;
    (void)argc;
    (void)argv;
    if (s->file_size > SCRIPT_BUFFER_LIMIT) return js_null();
    if (s->file_size) {
        bytes = (uint8_t *)malloc(s->file_size);
        if (!bytes) return js_null();
        memcpy(bytes, s->file, s->file_size);
    }
    index = dump_add(s, bytes, s->file_size, s->pe.is_pe, 0);
    return index >= 0 ? make_dumper(s, index, s->pe.is_pe) : js_null();
}
static JSVal bin_slice(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    (void)c;
    (void)self;
    return slice_bytes(s, s->file, s->file_size, argc, argv);
}
static JSVal bin_decompress_lzmat(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    (void)c;
    (void)self;
    return decompress_lzmat_buffer(s, s->file, s->file_size, argc, argv);
}
static JSVal bin_find_bytes(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    (void)c;
    (void)self;
    return find_bytes(s, s->file, s->file_size, argc, argv);
}

/* DotNet rebuilders transfer a new buffer into the same owned DUMPER pool as
 * Binary.copy. A failed registration consumes/frees that buffer as well. */
static JSVal dotnet_dumper(void *user, uint8_t *data, size_t size)
{
    xxdebug_script *s = (xxdebug_script *)user;
    int index = dump_add(s, data, size, 1, 0);
    return index >= 0 ? make_dumper(s, index, 1) : js_null();
}

static JSVal dotnet_open_buffer(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    DumpEntry *entry;
    int i;
    (void)self;
    if (argc < 1 || argc > 4) return js_throw(c, "DotNet.openBuffer expects a DUMPER and optional editable/aligned/strip booleans");
    for (i = 1; i < argc; ++i)
        if (argv[i].tag != JT_BOOL) return js_throw(c, "DotNet.openBuffer options must be booleans");
    entry = dump_of(s, c, argv[0]);
    if (!entry) return js_throw(c, "DotNet.openBuffer requires an owned DUMPER");
    return xxdebugscript_dotnet_open_copy(s->dotnet, entry->data, entry->size, argc - 1, argv + 1, 0);
}
static JSVal dotnet_open_buffer_metadata(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = u;
    DumpEntry *entry;
    (void)self;
    if (argc != 1 || !(entry = dump_of(s, c, argv[0]))) return js_throw(c, "DotNet.openBufferMetadata expects an owned DUMPER");
    return xxdebugscript_dotnet_open_copy(s->dotnet, entry->data, entry->size, 0, NULL, 1);
}

/* global hex() helper, since the interpreter's Number.toString(16) is not
 * relied upon here. */
static JSVal fn_hex(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    char buf[24];
    uint64_t v = 0;
    size_t i, length;
    (void)self;
    (void)u;
    if (argc != 1) return js_throw(c, "hex expects one exact integer or a hexadecimal string");
    if (argv[0].tag == JT_STR) {
        const char *text = js_str_data(argv[0]);
        length = js_str_len(argv[0]);
        if (length < 3u || length > 18u || text[0] != '0' || (text[1] != 'x' && text[1] != 'X'))
            return js_throw(c, "hex expects a hexadecimal string of up to sixteen digits");
        for (i = 2u; i < length; ++i) {
            unsigned digit = (unsigned char)text[i];
            if (digit >= '0' && digit <= '9') digit -= '0';
            else if (digit >= 'a' && digit <= 'f') digit -= 'a' - 10u;
            else if (digit >= 'A' && digit <= 'F') digit -= 'A' - 10u;
            else return js_throw(c, "hex expects a hexadecimal string");
            v = (v << 4u) | digit;
        }
    } else {
        double number = argv[0].tag == JT_NUM ? js_to_number(c, argv[0]) : NAN;
        if (!isfinite(number) || number != trunc(number) || fabs(number) > 9007199254740991.0) return js_throw(c, "hex numeric argument must be an exact script integer");
        v = (uint64_t)(int64_t)number;
    }
    snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)v);
    return js_str(c, buf);
}

/* ------------------------------------------------------------ binding  */

typedef struct {
    uint64_t bit;
    const char *name;
} TargetCapability;

static const TargetCapability TARGET_CAPABILITIES[] = {
    {XXDEBUGSCRIPT_CAP_SYMBOL_NAME, "symbol_name"},
    {XXDEBUGSCRIPT_CAP_RESOLVE_SYMBOL, "resolve_symbol"},
    {XXDEBUGSCRIPT_CAP_EXECUTE_WRITTEN_SKIP, "execute_written_skip"},
    {XXDEBUGSCRIPT_CAP_RESET_WRITTEN_PAGES, "reset_written_pages"},
    {XXDEBUGSCRIPT_CAP_POLL, "poll"},
    {XXDEBUGSCRIPT_CAP_GET_VECTOR128, "get_vector128"},
    {XXDEBUGSCRIPT_CAP_GET_SCALAR, "get_scalar"},
    {XXDEBUGSCRIPT_CAP_STATUS_STRING, "status_string"},
    {XXDEBUGSCRIPT_CAP_INSTRUCTION_LIMIT, "instruction_limit"},
};

uint64_t xxdebug_script_capabilities(const xxdebug_script *s)
{
    const xxdebugscript_target_ops *ops = s ? s->target.ops : NULL;
    uint64_t result = 0;
    if (!ops) return 0;
    if (ops->symbol_name) result |= XXDEBUGSCRIPT_CAP_SYMBOL_NAME;
    if (ops->resolve_symbol) result |= XXDEBUGSCRIPT_CAP_RESOLVE_SYMBOL;
    if (ops->set_execute_written_skip) result |= XXDEBUGSCRIPT_CAP_EXECUTE_WRITTEN_SKIP;
    if (ops->reset_written_pages) result |= XXDEBUGSCRIPT_CAP_RESET_WRITTEN_PAGES;
    if (ops->set_poll) result |= XXDEBUGSCRIPT_CAP_POLL;
    if (ops->get_vector128) result |= XXDEBUGSCRIPT_CAP_GET_VECTOR128;
    if (ops->get_scalar) result |= XXDEBUGSCRIPT_CAP_GET_SCALAR;
    if (ops->status_string) result |= XXDEBUGSCRIPT_CAP_STATUS_STRING;
    if (ops->set_instruction_limit) result |= XXDEBUGSCRIPT_CAP_INSTRUCTION_LIMIT;
    return result;
}

const char *xxdebug_script_adapter_name(const xxdebug_script *s)
{
    return s && s->target.adapter_name ? s->target.adapter_name : "custom target";
}

xxdebugscript_status xxdebug_script_require_capabilities(xxdebug_script *s, uint64_t required, const char **error)
{
    uint64_t available = xxdebug_script_capabilities(s), known = 0, missing;
    char message[256];
    size_t i;
    if (error) *error = NULL;
    if (!s) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    for (i = 0; i < sizeof(TARGET_CAPABILITIES) / sizeof(TARGET_CAPABILITIES[0]); ++i) known |= TARGET_CAPABILITIES[i].bit;
    if (required & ~known) {
        snprintf(message, sizeof(message), "%s: unknown capability mask 0x%llx", xxdebug_script_adapter_name(s), (unsigned long long)(required & ~known));
        set_error(s, message);
        if (error) *error = s->error;
        return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    }
    missing = required & ~available;
    for (i = 0; i < sizeof(TARGET_CAPABILITIES) / sizeof(TARGET_CAPABILITIES[0]); ++i) {
        if (missing & TARGET_CAPABILITIES[i].bit) {
            snprintf(message, sizeof(message), "%s target lacks required capability: %s", xxdebug_script_adapter_name(s), TARGET_CAPABILITIES[i].name);
            set_error(s, message);
            if (error) *error = s->error;
            return XXDEBUGSCRIPT_E_UNSUPPORTED;
        }
    }
    return XXDEBUGSCRIPT_OK;
}

static int capability_names(xxdebug_script *s, const char *text, uint64_t *required)
{
    const char *cursor = text;
    *required = 0;
    while (*cursor) {
        const char *start, *end;
        size_t i, length;
        int found = 0;
        while (*cursor == ' ' || *cursor == '\t' || *cursor == ',') ++cursor;
        if (!*cursor) break;
        start = cursor;
        while (*cursor && *cursor != ',') ++cursor;
        end = cursor;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
        length = (size_t)(end - start);
        for (i = 0; i < sizeof(TARGET_CAPABILITIES) / sizeof(TARGET_CAPABILITIES[0]); ++i) {
            if (strlen(TARGET_CAPABILITIES[i].name) == length && memcmp(start, TARGET_CAPABILITIES[i].name, length) == 0) {
                *required |= TARGET_CAPABILITIES[i].bit;
                found = 1;
                break;
            }
        }
        if (!found) {
            char message[256];
            snprintf(message, sizeof(message), "%s: unknown required capability: %.*s", xxdebug_script_adapter_name(s), (int)length, start);
            set_error(s, message);
            return 0;
        }
    }
    return 1;
}

static int validate_required_capabilities(xxdebug_script *s)
{
    JSVal value = option_get(s, "REQUIRE_CAPABILITIES");
    uint64_t required;
    int ok = 1;
    const char *error = NULL;
    if (js_is_undefined(value)) goto done;
    if (value.tag != JT_STR || js_str_len(value) != strlen(js_str_data(value))) {
        js_throw(s->js, "option REQUIRE_CAPABILITIES must be a comma-separated string");
        ok = 0;
        goto done;
    }
    if (!capability_names(s, js_str_data(value), &required)) {
        js_throw(s->js, "%s", s->error);
        ok = 0;
        goto done;
    }
    if (xxdebug_script_require_capabilities(s, required, &error) != XXDEBUGSCRIPT_OK) {
        js_throw(s->js, "%s", error ? error : "unsupported required capability");
        ok = 0;
    }
done:
    js_release(s->js, value);
    return ok;
}

static JSVal debugger_capabilities(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    uint64_t available = xxdebug_script_capabilities(s);
    JSVal result;
    size_t i;
    (void)self;
    if (argc) return js_throw(c, "capabilities expects no arguments");
    (void)argv;
    result = js_new_object(c);
    js_set(c, result, "adapter", js_str(c, xxdebug_script_adapter_name(s)));
    js_set(c, result, "abi", js_num(s->target.ops ? s->target.ops->abi_version : 0));
    js_set(c, result, "mask", js_num((double)available));
    for (i = 0; i < sizeof(TARGET_CAPABILITIES) / sizeof(TARGET_CAPABILITIES[0]); ++i)
        js_set(c, result, TARGET_CAPABILITIES[i].name, js_bool((available & TARGET_CAPABILITIES[i].bit) != 0));
    return result;
}

static JSVal debugger_require_capabilities(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebug_script *s = (xxdebug_script *)u;
    char *names;
    uint64_t required;
    const char *error = NULL;
    xxdebugscript_status status;
    (void)self;
    if (argc != 1) return js_throw(c, "requireCapabilities expects a comma-separated string");
    names = js_to_cstr(c, argv[0]);
    if (!names) return js_throw(c, "requireCapabilities expects a comma-separated string");
    if (!capability_names(s, names, &required)) {
        free(names);
        return js_throw(c, "%s", s->error);
    }
    free(names);
    status = xxdebug_script_require_capabilities(s, required, &error);
    return status == XXDEBUGSCRIPT_OK ? js_bool(1) : js_throw(c, "%s", error ? error : "unsupported required capability");
}

static void install_debugger_methods(xxdebug_script *s, JSVal dbg)
{
    JSCtx *c = s->js;
    void *u = s;

    js_def_method(c, dbg, "onStep", dbg_on_step, 1, u);
    js_def_method(c, dbg, "setWindowsDep", dbg_set_windows_dep, 1, u);
    js_def_method(c, dbg, "onInput", dbg_on_input, 1, u);
    js_def_method(c, dbg, "onExit", dbg_on_exit, 1, u);
    js_def_method(c, dbg, "exitCode", dbg_exit_code, 0, u);
    js_def_method(c, dbg, "onOutput", dbg_on_output, 1, u);
    js_def_method(c, dbg, "setEntryPointBreakpoint", dbg_set_entry, 2, u);
    js_def_method(c, dbg, "setBreakpoint", dbg_set_bp, 3, u);
    js_def_method(c, dbg, "resolveApi", dbg_resolve_api, 1, u);
    js_def_method(c, dbg, "setApiBreakpoint", dbg_set_api_bp, 3, u);
    js_def_method(c, dbg, "hookApi", dbg_hook_api, 4, u);
    js_def_method(c, dbg, "setBreakpointOnce", dbg_set_bp_once, 2, u);
    js_def_method(c, dbg, "setWrittenExecBreakpoint", dbg_set_written_exec, 2, u);
    js_def_method(c, dbg, "setWrittenExecSkip", dbg_set_written_skip, 2, u);
    js_def_method(c, dbg, "resetWrittenPages", dbg_reset_written_pages, 0, u);
    js_def_method(c, dbg, "setInstructionLimit", dbg_set_instruction_limit, 1, u);
    js_def_method(c, dbg, "setHardwareBreakpoint", dbg_set_hw, 3, u);
    js_def_method(c, dbg, "setWriteWatch", dbg_write_watch, 4, u);
    js_def_method(c, dbg, "setAccessWatch", dbg_access_watch, 4, u);
    js_def_method(c, dbg, "removeBreakpoint", dbg_remove_bp, 1, u);
    js_def_method(c, dbg, "removeApiBreakpoint", dbg_remove_bp, 1, u);
    js_def_method(c, dbg, "removeApiHook", dbg_remove_bp, 1, u);
    js_def_method(c, dbg, "read", dbg_read, 2, u);
    js_def_method(c, dbg, "readU8", dbg_ru8, 1, u);
    js_def_method(c, dbg, "readU16", dbg_ru16, 1, u);
    js_def_method(c, dbg, "readU32", dbg_ru32, 1, u);
    js_def_method(c, dbg, "readU8Hex", dbg_read_u8_hex, 1, u);
    js_def_method(c, dbg, "readU16Hex", dbg_read_u16_hex, 1, u);
    js_def_method(c, dbg, "readU32Hex", dbg_read_u32_hex, 1, u);
    js_def_method(c, dbg, "readU64Hex", dbg_read_u64_hex, 1, u);
    js_def_method(c, dbg, "readPointerHex", dbg_read_pointer_hex, 1, u);
    js_def_method(c, dbg, "readU64", dbg_ru64, 1, u);
    js_def_method(c, dbg, "writeU8", dbg_wu8, 2, u);
    js_def_method(c, dbg, "writeU16", dbg_wu16, 2, u);
    js_def_method(c, dbg, "writeU32", dbg_wu32, 2, u);
    js_def_method(c, dbg, "writeU64", dbg_wu64, 2, u);
    js_def_method(c, dbg, "cilSlotType", dbg_cil_slot_type, 1, u);
    js_def_method(c, dbg, "regHex", dbg_reg_hex, 1, u);
    js_def_method(c, dbg, "reg", dbg_reg, 1, u);
    js_def_method(c, dbg, "setReg", dbg_set_reg, 2, u);
    js_def_method(c, dbg, "ip", dbg_ip, 0, u);
    js_def_method(c, dbg, "instruction", dbg_instruction, 0, u);
    js_def_method(c, dbg, "imageBase", dbg_image_base, 0, u);
    js_def_method(c, dbg, "byteOrder", dbg_byte_order, 0, u);
    js_def_method(c, dbg, "pointerSize", dbg_pointer_size, 0, u);
    js_def_method(c, dbg, "dump", dbg_dump, 2, u);
    js_def_method(c, dbg, "dumpAndRebuildAsPE", dbg_dump_pe, 1, u);
    js_def_method(c, dbg, "dumpAndRebuildAsELF", dbg_dump_elf, 2, u);
    js_def_method(c, dbg, "dumpAndRebuildAsMachO", dbg_dump_macho, 1, u);
    js_def_method(c, dbg, "dumpAndRebuildAsMZ", dbg_dump_mz, 4, u);
    js_def_method(c, dbg, "clearRelocations", dbg_clear_relocations, 0, u);
    js_def_method(c, dbg, "addRelocation", dbg_add_relocation, 2, u);
    js_def_method(c, dbg, "setRelocationsComplete", dbg_complete_relocations, 0, u);
    js_def_method(c, dbg, "clearImports", dbg_clear_imports, 0, u);
    js_def_method(c, dbg, "addImport", dbg_add_import, 3, u);
    js_def_method(c, dbg, "addImportFromMetadata", dbg_add_import_from_metadata, 3, u);
    js_def_method(c, dbg, "setImportsComplete", dbg_complete_imports, 0, u);
    js_def_method(c, dbg, "relocationCount", dbg_relocation_count, 0, u);
    js_def_method(c, dbg, "step", dbg_step, 0, u);
    js_def_method(c, dbg, "cont", dbg_cont, 0, u);
    js_def_method(c, dbg, "stop", dbg_stop, 0, u);
    js_def_method(c, dbg, "symbolName", dbg_symbol_name, 1, u);
    js_def_method(c, dbg, "findSignature", dbg_find_signature, 3, u);
    js_def_method(c, dbg, "log", dbg_log, 1, u);
}

static void install(xxdebug_script *s)
{
    JSCtx *c = s->js;
    JSVal g = js_global(c);
    JSVal dbg = js_new_object(c);
    JSVal pe = js_new_object(c);
    void *u = s;

    js_def_method(c, dbg, "create", dbg_create, 1, u);
    js_def_method(c, dbg, "getOption", dbg_get_option, 1, u);
    js_def_method(c, dbg, "capabilities", debugger_capabilities, 0, u);
    js_def_method(c, dbg, "requireCapabilities", debugger_require_capabilities, 1, u);
    if (s->target.ops) install_debugger_methods(s, dbg);
    js_set(c, g, "DEBUGGER", dbg);

    js_def_method(c, pe, "isSectionNamePresent", pe_is_section, 1, u);
    js_def_method(c, pe, "getNumberOfSections", pe_num_sections, 0, u);
    js_def_method(c, pe, "getSectionName", pe_section_name, 1, u);
    js_def_method(c, pe, "isPE", pe_is_pe, 0, u);
    js_def_method(c, pe, "getMachine", pe_machine, 0, u);
    js_def_method(c, pe, "getEntryPointAddress", pe_entry, 0, u);
    js_def_method(c, pe, "getImageBase", pe_base, 0, u);
    js_def_method(c, pe, "size", bin_size, 0, u);
    js_def_method(c, pe, "readU8", bin_read, 1, u);
    if (s->target.ops) {
        js_def_method(c, pe, "copy", bin_copy, 0, u);
        js_def_method(c, pe, "slice", bin_slice, 2, u);
        js_def_method(c, pe, "decompressLzmat", bin_decompress_lzmat, 1, u);
    }
    js_def_method(c, pe, "findBytes", bin_find_bytes, 3, u);
    js_set(c, g, "PE", js_dup(pe));
    js_set(c, g, "Binary", js_dup(pe));

    js_def_fn(c, "hex", fn_hex, 1, u);
    if (s->dotnet) {
        xxdebugscript_dotnet_install(s->dotnet);
        JSVal dotnet = js_get(c, g, "DotNet");
        js_def_method(c, dotnet, "openBuffer", dotnet_open_buffer, 4, s);
        js_def_method(c, dotnet, "openBufferMetadata", dotnet_open_buffer_metadata, 1, s);
        js_release(c, dotnet);
    }

    js_release(c, pe);
    js_release(c, g);
}

/* ------------------------------------------------------------ driver  */

static JSVal call_event(xxdebug_script *s, JSVal cb, JSVal self, int argc, JSVal *args)
{
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    if (s->telemetry) {
        uint64_t start = xxds_now_ns();
        JSVal value = js_call(s->js, cb, self, argc, args);
        s->telemetry->callback_ns += xxds_elapsed_ns(start);
        return value;
    }
#endif
    return js_call(s->js, cb, self, argc, args);
}

static void dispatch(xxdebug_script *s, JSVal cb)
{
    JSCtx *c = s->js;
    JSVal g = js_global(c);
    JSVal r = call_event(s, cb, g, 0, NULL);
    js_release(c, r);
    js_release(c, g);
}

static int api_word(xxdebug_script *s, uint64_t address, unsigned width, uint64_t *value)
{
    uint8_t bytes[8];
    uint64_t maximum = width == 4u ? UINT32_MAX : UINT64_MAX;
    size_t got = 0;
    unsigned i;
    *value = 0;
    if (address > maximum || width - 1u > maximum - address || target_read(s, address, bytes, width, &got) != XXDEBUGSCRIPT_OK || got != width) return 0;
    for (i = 0; i < width; ++i) *value |= (uint64_t)bytes[i] << (i * 8u);
    return 1;
}
static JSVal api_value(JSCtx *c, uint64_t value)
{
    char text[0x20];
    if (value <= UINT64_C(0x1fffffffffffff)) return js_num((double)value);
    snprintf(text, sizeof(text), "0x%llx", (unsigned long long)value);
    return js_str(c, text);
}
static void dispatch_api_hook(xxdebug_script *s, BpEntry *entry)
{
    xxdebugscript_registers before, after;
    ApiHookAbi abi;
    uint64_t ret, argument, sp, mask, cleanup;
    unsigned i, width, count = entry->api_argc;
    int is_cdecl = entry->api_cdecl;
    JSVal cb = js_dup(entry->cb), call, args, global, result;
    JSCtx *c = s->js;
    if (target_get_registers(s, &before) != XXDEBUGSCRIPT_OK || !api_hook_abi_for_mode(before.mode, &abi)) {
        js_release(c, cb);
        (void)js_throw(c, "cannot read API hook registers for a supported ABI");
        return;
    }
    width = abi.width;
    mask = width == 4u ? UINT32_MAX : UINT64_MAX;
    sp = before.sp & mask;
    cleanup = abi.return_on_stack ? width + ((abi.callee_pops_args && !is_cdecl) ? count * width : 0u) : 0u;
    ret = abi.return_on_stack ? 0u : before.gpr[abi.return_gpr];
    if (sp > mask - cleanup || (abi.return_on_stack && !api_word(s, sp, width, &ret))) {
        js_release(c, cb);
        (void)js_throw(c, "invalid API return frame");
        return;
    }
    call = js_new_object(c);
    args = js_new_array(c);
    js_set(c, call, "name", js_str(c, entry->api_name));
    js_set(c, call, "address", api_value(c, before.pc));
    js_set(c, call, "returnAddress", api_value(c, ret));
    for (i = 0; i < count; ++i) {
        if (i < abi.register_count) {
            argument = before.gpr[abi.argument_gprs[i]];
        } else {
            uint64_t offset = abi.stack_arg_offset + (i - abi.register_count) * (uint64_t)width;
            if (offset > mask - sp || !api_word(s, sp + offset, width, &argument)) {
                js_release(c, cb);
                js_release(c, args);
                js_release(c, call);
                (void)js_throw(c, "cannot read API argument %u", i);
                return;
            }
        }
        js_set_index(c, args, i, api_value(c, argument));
    }
    js_set(c, call, "args", args);
    global = js_global(c);
    result = call_event(s, cb, global, 1, &call);
    js_release(c, cb);
    js_release(c, global);
    js_release(c, call);
    if (!js_has_exception(c) && !js_is_undefined(result)) {
        double value = result.tag == JT_NUM ? js_to_number(c, result) : NAN;
        if (!isfinite(value) || value != trunc(value) || fabs(value) > 9007199254740991.0 || (width == 4u && (value < -2147483648.0 || value > 4294967295.0))) {
            (void)js_throw(c, "API hook must return undefined or an exact integer fitting the return register");
        } else if (target_get_registers(s, &after) != XXDEBUGSCRIPT_OK) {
            (void)js_throw(c, "cannot read API return registers");
        } else {
            after.gpr[0] = (uint64_t)(int64_t)value & mask;
            if (abi.return_on_stack) {
                after.sp = sp + cleanup;
                after.gpr[4] = after.sp;
                after.pc = ret;
            } else if (before.mode == XXDEBUGSCRIPT_MODE_ARM_A32 || before.mode == XXDEBUGSCRIPT_MODE_ARM_T32) {
                /* A callback return is equivalent to BX LR: bit zero selects
                 * the ARM/Thumb state and is not part of the instruction address. */
                after.pc = ret & ~UINT64_C(1);
                after.flags = (after.flags & ~UINT64_C(0x20)) | (ret & 1u ? UINT64_C(0x20) : 0u);
            } else {
                after.pc = ret;
            }
            after.ip = after.pc;
            if (target_set_registers(s, &after) != XXDEBUGSCRIPT_OK) (void)js_throw(c, "cannot apply API hook return");
        }
    }
    js_release(c, result);
}

static void dispatch_bp(xxdebug_script *s, uint32_t id)
{
    BpEntry *e = bp_find(s, id);
    if (!e) return;
    if (e->api_hook) dispatch_api_hook(s, e);
    else {
        JSVal cb = js_dup(e->cb);
        dispatch(s, cb);
        js_release(s->js, cb);
    }
    e = bp_find(s, id);
    if (e && e->shots > 0 && --e->shots == 0) {
        target_remove_breakpoint(s, id);
        js_release(s->js, e->cb);
        free(e->api_name);
        e->api_name = NULL;
        e->used = 0;
    }
}

static int drive(xxdebug_script *s, const char **error)
{
    const xxdebugscript_target_ops *ops = s->target.ops;
    void *context = s->target.context;
    xxdebugscript_launch_options opt;
    const char *self_argv[1];
    xxdebugscript_status st;

    memset(&opt, 0, sizeof(opt));
    opt.path = s->target_path;
    opt.format = s->format;
    opt.flags = s->flags;
    opt.working_directory = s->workdir;
    opt.image_base = s->requested_base;
    if (s->argc > 0 && s->argv) {
        opt.argc = s->argc;
        opt.argv = s->argv;
    } else {
        self_argv[0] = s->target_path;
        opt.argc = 1;
        opt.argv = self_argv;
    }
    st = ops->launch(context, &opt);
    s->launched = 1;
    if (st != XXDEBUGSCRIPT_OK) {
        /* Only annotate launch failures for an ELF shared object. A regular
         * program may accept an unrelated argument named --export. */
        if (opt.argc > 1 && opt.argv[1] && !strncmp(opt.argv[1], "--export=", 9) &&
            s->file_size >= 18 && !memcmp(s->file, "\177ELF", 4) &&
            ((s->file[5] == 1 && s->file[16] == 3 && !s->file[17]) ||
             (s->file[5] == 2 && !s->file[16] && s->file[17] == 3))) {
            const char *name = opt.argv[1] + 9;
            if (st == XXDEBUGSCRIPT_E_INVALID_ARGUMENT && !*name) {
                set_error(s, "ELF library: expected a function name after --export= (use --export=NAME)");
            } else if (st == XXDEBUGSCRIPT_E_NOT_FOUND && *name) {
                char message[256], label[129];
                size_t n = 0;
                while (name[n] && n < sizeof(label) - 1) {
                    unsigned char ch = (unsigned char)name[n];
                    label[n++] = ch >= 32 && ch <= 126 ? (char)ch : '?';
                }
                label[n] = 0;
                snprintf(message, sizeof(message), "ELF launch with --export=%s%s: %s", label, name[n] ? "..." : "", target_status_string(s, st));
                set_error(s, message);
            } else goto failed;
            if (error) *error = s->error;
            return 0;
        }
        goto failed;
    }

    for (;;) {
        xxdebugscript_event ev;
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
        if (s->telemetry) xxds_begin_stage(s->telemetry);
#endif
        st = ops->wait_event(context, &ev);
        if (st != XXDEBUGSCRIPT_OK) {
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
            if (s->telemetry) xxds_end_stage(s->telemetry, NULL);
#endif
            if (s->cancelled) {
                set_error(s, XXDEBUGSCRIPT_CANCELLED);
                if (error) *error = s->error;
                /* A cancelled run never resumes or waits for another event. */
                ops->terminate(context, 1);
                return 0;
            }
            goto failed;
        }
        /* Output can arrive before the stop for the requested instruction. */
        int stepping = s->pending_resume == 1;
        s->pending_resume = ev.kind == XXDEBUGSCRIPT_EVENT_OUTPUT && stepping;
        switch (ev.kind) {
            case XXDEBUGSCRIPT_EVENT_CREATED:
                s->image_base = ev.image_base;
                s->entry_addr = ev.entry;
                s->mode = ev.mode;
                if (!js_is_undefined(s->create_cb)) dispatch(s, s->create_cb);
                break;
            case XXDEBUGSCRIPT_EVENT_BREAKPOINT:
                /* A guest trap (id zero) can replace a single-step stop. */
                if (stepping && !ev.breakpoint_id && !bp_find(s, 0) && !js_is_undefined(s->step_cb))
                    dispatch(s, s->step_cb);
                else dispatch_bp(s, ev.breakpoint_id);
                break;
            case XXDEBUGSCRIPT_EVENT_WATCHPOINT:
                dispatch_bp(s, ev.breakpoint_id);
                break;
            case XXDEBUGSCRIPT_EVENT_STEP:
                if (!js_is_undefined(s->step_cb)) dispatch(s, s->step_cb);
                break;
            case XXDEBUGSCRIPT_EVENT_EXITED:
                s->exited = 1;
                s->exit_code = (int)ev.exit_code;
                if (!js_is_undefined(s->exit_cb)) dispatch(s, s->exit_cb);
                break;
            case XXDEBUGSCRIPT_EVENT_OUTPUT:
                if (ev.text_size) fwrite(ev.text, 1, ev.text_size, ev.stream == 2 ? stderr : stdout);
                fflush(ev.stream == 2 ? stderr : stdout);
                if (ev.text_size && !js_is_undefined(s->output_cb)) {
                    JSCtx *c = s->js;
                    JSVal args[] = {js_strn(c, ev.text, ev.text_size), js_int(ev.stream)};
                    JSVal global = js_global(c);
                    JSVal result = call_event(s, s->output_cb, global, 2, args);
                    js_release(c, result);
                    js_release(c, global);
                    js_release(c, args[0]);
                }
                break;
            case XXDEBUGSCRIPT_EVENT_EXCEPTION: {
                char message[256];
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
                if (s->telemetry) xxds_end_stage(s->telemetry, &ev);
#endif
                if (s->cancelled)
                    snprintf(message, sizeof(message), "%s", XXDEBUGSCRIPT_CANCELLED);
                else
                    snprintf(message, sizeof(message), "target exception %s at 0x%llx", ev.text ? ev.text : "target fault", (unsigned long long)ev.address);
                set_error(s, message);
                if (error) *error = s->error;
                ops->terminate(context, 1);
                return 0;
            }
            case XXDEBUGSCRIPT_EVENT_INPUT_REQUIRED:
                if (!js_is_undefined(s->input_cb)) {
                    JSCtx *c = s->js;
                    JSVal global = js_global(c);
                    JSVal reply = call_event(s, s->input_cb, global, 0, NULL);
                    int provided = reply.tag == JT_BOOL && js_to_bool(c, reply);
                    js_release(c, reply);
                    js_release(c, global);
                    if (provided || s->stop || js_has_exception(c)) break;
                }
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
                if (s->telemetry) xxds_end_stage(s->telemetry, &ev);
#endif
                set_error(s, "target requires input; no input was provided");
                if (error) *error = s->error;
                ops->terminate(context, 1);
                return 0;
            default: break;
        }
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
        if (s->telemetry) xxds_end_stage(s->telemetry, &ev);
#endif
        if (js_has_exception(s->js)) {
            set_error(s, js_error(s->js));
            if (error) *error = s->error;
            js_clear_error(s->js);
            /* Failed scripts must not accidentally resume a borrowed engine. */
            ops->terminate(context, 1);
            return 0;
        }
        if (s->exited) break;
        if (s->stop || s->pending_resume == 2) {
            if (s->detach_on_success) {
                char message[256];
                st = ops->detach(context);
                if (st == XXDEBUGSCRIPT_OK) {
                    s->detached = 1;
                    break;
                }
                snprintf(message, sizeof(message), "detach failed: %s", target_status_string(s, st));
                set_error(s, message);
                if (error) *error = s->error;
                /* A failed detach must never leave a launched target stopped.
                 * Do not resume or wait after this final termination request. */
                ops->terminate(context, 1);
                return 0;
            }
            st = ops->terminate(context, 0);
            if (st != XXDEBUGSCRIPT_OK) goto failed;
            while ((st = ops->wait_event(context, &ev)) == XXDEBUGSCRIPT_OK) {
                if (ev.kind == XXDEBUGSCRIPT_EVENT_EXITED) {
                    s->stopped_by_script = 1;
                    s->exited = 1;
                    s->exit_code = (int)ev.exit_code;
                    break;
                }
                st = ops->resume(context, 0);
                if (st != XXDEBUGSCRIPT_OK) break;
            }
            if (st != XXDEBUGSCRIPT_OK) goto failed;
            break;
        }
        st = ops->resume(context, s->pending_resume == 1);
        if (st != XXDEBUGSCRIPT_OK) goto failed;
    }
    return 1;
failed:
    set_error(s, target_status_string(s, st));
    if (error) *error = s->error;
    return 0;
}

/* ------------------------------------------------------------ public  */

static xxdebug_script *new_script(const xxdebugscript_target *target, const char *target_path)
{
    xxdebug_script *s = (xxdebug_script *)calloc(1, sizeof(*s));
    xx_io_device *file;

    if (!s) return NULL;
    if (target) s->target = *target;
#ifdef XXDEBUGSCRIPT_HAVE_EMUL
    s->telemetry = xxds_emul_telemetry(target);
#endif
    s->format = XXDEBUGSCRIPT_FORMAT_AUTO;
    s->exit_code = -1;
    if (target_path) {
        s->target_path = strdup(target_path);
        if (!s->target_path) goto failed;
    }

    file = target_path ? xx_io_file_open(target_path, "rb") : NULL;
    if (file) {
        int64_t n = xx_io_size(file);
        if (n > 0 && (uint64_t)n <= SIZE_MAX) {
            size_t size = (size_t)n;
            uint8_t *bytes = (uint8_t *)malloc(size);
            if (bytes && xx_io_read_at(file, 0, bytes, size)) {
                s->file = bytes;
                s->file_size = size;
            } else {
                free(bytes);
            }
        }
        xx_io_close(file);
    }
    pe_parse(&s->pe, s->file, s->file_size);

    s->js = js_new();
    if (!s->js) goto failed;
    s->create_cb = js_undefined();
    s->step_cb = js_undefined();
    s->input_cb = js_undefined();
    s->exit_cb = js_undefined();
    s->output_cb = js_undefined();
    if (target) {
        s->dotnet = xxdebugscript_dotnet_create(s->js);
        if (!s->dotnet) goto failed;
        xxdebugscript_dotnet_bind(s->dotnet, s->file, s->file_size);
        xxdebugscript_dotnet_set_dumper(s->dotnet, dotnet_dumper, s);
    }
    install(s);
    s->owns_target = target != NULL;
    return s;

failed:
    xxdebug_script_free(s);
    return NULL;
}

xxdebug_script *xxdebug_script_new_target(const xxdebugscript_target *target, const char *target_path)
{
    const xxdebugscript_target_ops *ops;
    if (!target || !target_path || !(ops = target->ops) || (ops->abi_version < 8 || ops->abi_version > XXDEBUGSCRIPT_TARGET_ABI) || !ops->launch || !ops->wait_event || !ops->resume ||
        !ops->terminate || !ops->read_memory || !ops->write_memory || !ops->get_registers || !ops->set_registers || !ops->get_mode || !ops->set_breakpoint ||
        !ops->remove_breakpoint)
        return NULL;
    return new_script(target, target_path);
}

xxdebug_script *xxdebug_script_new_automation(const char *target_path)
{
    return new_script(NULL, target_path);
}

JSCtx *xxdebug_script_context(xxdebug_script *s)
{
    return s ? s->js : NULL;
}


void xxdebug_script_set_launch(xxdebug_script *s, xxdebugscript_format format, xxdebugscript_launch_flags flags, int argc, const char *const *argv,
                               const char *working_directory)
{
    if (!s) return;
    s->format = format;
    s->flags = flags;
    s->argc = argc;
    s->argv = argv;
    s->workdir = working_directory;
}

void xxdebug_script_set_image_base(xxdebug_script *s, uint64_t image_base)
{
    if (s) s->requested_base = image_base;
}

int xxdebug_script_set_options(xxdebug_script *s, const char *text, const char **error)
{
    OptionList parsed = {0};
    if (error) *error = NULL;
    if (!s) return 0;
    if (s->running) {
        set_error(s, "cannot change script options during execution");
        if (error) *error = s->error;
        return 0;
    }
    js_clear_error(s->js);
    if (!options_parse(s, text, &parsed)) {
        if (error) *error = s->error;
        js_clear_error(s->js);
        return 0;
    }
    options_free(s, &s->overrides);
    s->overrides = parsed;
    return 1;
}

static int load_default_options(xxdebug_script *s)
{
    JSCtx *c = s->js;
    JSVal global = js_global(c), function = js_get(c, global, "getDefaultOptions"), result;
    OptionList defaults = {0};
    int ok = 1;
    if (js_has_exception(c)) {
        set_error(s, js_error(c));
        ok = 0;
        goto done;
    }
    if (js_is_undefined(function)) goto done;
    if (!js_is_callable(function)) {
        set_error(s, "getDefaultOptions must be a function");
        ok = 0;
        goto done;
    }
    result = js_call(c, function, global, 0, NULL);
    if (js_has_exception(c)) {
        set_error(s, js_error(c));
        ok = 0;
    } else if (result.tag != JT_STR) {
        set_error(s, "getDefaultOptions must return a string");
        ok = 0;
    } else if (strlen(js_str_data(result)) != js_str_len(result)) {
        set_error(s, "getDefaultOptions returned an embedded NUL");
        ok = 0;
    } else if (!options_parse(s, js_str_data(result), &defaults)) ok = 0;
    js_release(c, result);
    if (ok) s->defaults = defaults;
done:
    js_release(c, function);
    js_release(c, global);
    return ok;
}

static int run_script(xxdebug_script *s, const char *source, size_t size, const char *name, const char **error)
{
    JSVal g, init, r;
    int ok;

    if (error) *error = NULL;
    if (!s) return 0;

    js_clear_error(s->js);
    if (js_is_bytecode(source, size)) ok = js_eval_nested_bytecode(s->js, source, size, name ? name : "script");
    else ok = js_eval(s->js, source, name ? name : "script", NULL);
    if (!ok) {
        set_error(s, js_error(s->js));
        if (error) *error = s->error;
        return 0;
    }

    if (!load_default_options(s)) {
        if (error) *error = s->error;
        js_clear_error(s->js);
        return 0;
    }
    /* Capability requirements are route preconditions: no init(), launch,
     * breakpoint, register or memory operation may precede this check. */
    if (!validate_required_capabilities(s)) {
        set_error(s, js_error(s->js));
        if (error) *error = s->error;
        js_clear_error(s->js);
        return 0;
    }

    g = js_global(s->js);
    init = js_get(s->js, g, "init");
    if (!js_is_callable(init)) {
        js_release(s->js, init);
        js_release(s->js, g);
        set_error(s, "script has no init() function");
        if (error) *error = s->error;
        return 0;
    }
    r = js_call(s->js, init, g, 0, NULL);
    js_release(s->js, r);
    js_release(s->js, init);
    js_release(s->js, g);
    if (js_has_exception(s->js)) {
        set_error(s, js_error(s->js));
        if (error) *error = s->error;
        js_clear_error(s->js);
        return 0;
    }

    if (!s->wants_debug) return 1;
    return drive(s, error);
}

static int run_buffer(xxdebug_script *s, const char *source, size_t size, const char *name, const char **error)
{
    JSVal global;
    int ok;
    if (error) *error = NULL;
    if (!s) return 0;
    if (s->running) {
        set_error(s, "cannot run a script recursively");
        if (error) *error = s->error;
        return 0;
    }
    if (!source || !size || (!js_is_bytecode(source, size) && memchr(source, 0, size))) {
        set_error(s, !source || !size ? "empty script" : "embedded NUL in script source");
        if (error) *error = s->error;
        return 0;
    }
    s->running = 1;
    s->cancelled = 0;
    s->stop = s->stopped_by_script = s->exited = s->pending_resume = 0;
    s->detached = 0;
    s->exit_code = -1;
    js_clear_error(s->js);
    xxdebugscript_dotnet_bind(s->dotnet, s->file, s->file_size);
    options_free(s, &s->defaults);
    global = js_global(s->js);
    /* An earlier run's entry point must not satisfy this script. */
    js_set(s->js, global, "init", js_undefined());
    js_set(s->js, global, "getDefaultOptions", js_undefined());
    js_release(s->js, global);
    ok = run_script(s, source, size, name, error);
    s->running = 0;
    return ok;
}

int xxdebug_script_run(xxdebug_script *s, const char *source, size_t size, const char *name, const char **error)
{
    if (error) *error = NULL;
    if (!s) return 0;
    if (!source || !size) return run_buffer(s, NULL, 0, name, error);
    if (size == SIZE_MAX) {
        set_error(s, "script too large");
        if (error) *error = s->error;
        return 0;
    }
    if (js_is_bytecode(source, size)) return run_buffer(s, source, size, name, error);
    /* js_eval takes a C string. Never read beyond the caller's span. */
    if (!source[size - 1]) return run_buffer(s, source, size - 1, name, error);
    char *text = (char *)malloc(size + 1);
    if (!text) {
        set_error(s, "out of memory reading script");
        if (error) *error = s->error;
        return 0;
    }
    memcpy(text, source, size);
    text[size] = 0;
    int result = run_buffer(s, text, size, name, error);
    free(text);
    return result;
}

static char *script_file_data(const char *path, size_t *size, const char **error)
{
    if (!path || !*path) {
        *error = "missing script path";
        return NULL;
    }
    xx_io_device *file = xx_io_file_open(path, "rb");
    if (!file) {
        *error = "cannot open script";
        return NULL;
    }
    int64_t n = xx_io_size(file);
    if (n <= 0 || (uint64_t)n >= SIZE_MAX / 2) {
        *error = n == 0 ? "empty script" : "cannot read script size";
        xx_io_close(file);
        return NULL;
    }
    *size = (size_t)n;
    char *buf = (char *)malloc(*size + 1);
    if (!buf || !xx_io_read_at(file, 0, buf, *size)) {
        *error = buf ? "cannot read script" : "out of memory reading script";
        free(buf);
        xx_io_close(file);
        return NULL;
    }
    buf[*size] = 0;
    xx_io_close(file);
    return buf;
}

int xxdebug_script_check_file(const char *script_path, char *error, size_t capacity)
{
    const char *message = NULL;
    size_t size = 0;
    char *buf = script_file_data(script_path, &size, &message);
    JSCtx *js = buf ? js_new() : NULL;
    int ok = js && js_check_program(js, buf, size, script_path);
    if (buf && !ok) message = js ? js_error(js) : "cannot initialize JavaScript parser";
    if (error && capacity) snprintf(error, capacity, "%s", ok ? "" : message ? message : "invalid script");
    if (js) js_free(js);
    free(buf);
    return ok;
}

int xxdebug_script_run_file(xxdebug_script *s, const char *script_path, const char **error)
{
    if (error) *error = NULL;
    if (!s) return 0;
    const char *message = NULL;
    size_t size = 0;
    char *buf = script_file_data(script_path, &size, &message);
    if (!buf) {
        set_error(s, message);
        if (error) *error = s->error;
        return 0;
    }
    int rc = run_buffer(s, buf, size, script_path, error);
    free(buf);
    return rc;
}

void xxdebug_script_info_free(xxdebug_script_info *info)
{
    if (!info) return;
    free(info->name);
    free(info->version);
    free(info->description);
    free(info->default_options);
    memset(info, 0, sizeof(*info));
}

/* A string result of fn(), or of fn().key when key is set; "" when the
 * function or the property is missing. NULL on an exception or no memory. */
static char *describe_call(JSCtx *c, const char *fn, const char *key)
{
    JSVal global = js_global(c), function = js_get(c, global, fn), result, value;
    char *text = NULL;
    if (!js_is_callable(function)) {
        js_release(c, function);
        js_release(c, global);
        text = (char *)malloc(1);
        if (text) text[0] = 0;
        return text;
    }
    result = js_call(c, function, global, 0, NULL);
    if (!js_has_exception(c)) {
        if (key && result.tag == JT_OBJ) {
            value = js_get(c, result, key);
            text = js_is_undefined(value) ? NULL : js_to_cstr(c, value);
            js_release(c, value);
            if (!text && (text = (char *)malloc(1)) != NULL) text[0] = 0;
        } else if (!key && !js_is_undefined(result))
            text = js_to_cstr(c, result);
        else if ((text = (char *)malloc(1)) != NULL)
            text[0] = 0;
    }
    js_release(c, result);
    js_release(c, function);
    js_release(c, global);
    return text;
}

int xxdebug_script_describe(const char *script_path, xxdebug_script_info *info, char *error, size_t error_capacity)
{
    xxdebug_script *s;
    const char *failure = NULL;
    size_t n = 0;
    if (error && error_capacity) error[0] = 0;
    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    char *source = script_file_data(script_path, &n, &failure);
    if (source && !js_is_bytecode(source, n) && memchr(source, 0, n)) failure = "embedded NUL in script source";
    if (failure) {
        free(source);
        if (error && error_capacity) snprintf(error, error_capacity, "%s", failure);
        return 0;
    }
    s = xxdebug_script_new_automation(NULL);
    if (!s) {
        free(source);
        if (error && error_capacity) snprintf(error, error_capacity, "out of memory");
        return 0;
    }
    js_clear_error(s->js);
    if (js_is_bytecode(source, n) ? !js_eval_nested_bytecode(s->js, source, n, script_path) : !js_eval(s->js, source, script_path, NULL))
        failure = js_error(s->js);
    else {
        info->name = describe_call(s->js, "getScriptInfo", "name");
        info->version = describe_call(s->js, "getScriptInfo", "version");
        info->description = describe_call(s->js, "getDescription", NULL);
        info->default_options = describe_call(s->js, "getDefaultOptions", NULL);
        if (!info->name || !info->version || !info->description || !info->default_options) failure = js_has_exception(s->js) ? js_error(s->js) : "out of memory";
    }
    if (failure && error && error_capacity) snprintf(error, error_capacity, "%s", failure && *failure ? failure : "script error");
    xxdebug_script_free(s);
    free(source);
    if (failure) {
        xxdebug_script_info_free(info);
        return 0;
    }
    return 1;
}

/* Target-side poll: forward to the caller's callback and remember a cancel so
 * the run reports exactly XXDEBUGSCRIPT_CANCELLED. */
static int script_poll(void *context, uint64_t instructions)
{
    xxdebug_script *s = (xxdebug_script *)context;
    if (!s->poll || !s->poll(s->poll_context, instructions)) return 0;
    s->cancelled = 1;
    return 1;
}

int xxdebug_script_set_poll(xxdebug_script *s, xxdebug_script_poll_fn poll, void *context)
{
    const xxdebugscript_target_ops *ops;
    if (!s) return 0;
    ops = s->target.ops;
    s->poll = poll;
    s->poll_context = context;
    s->cancelled = 0;
    if (!ops || !ops->set_poll) return poll == NULL;
    return ops->set_poll(s->target.context, poll ? script_poll : NULL, s) == XXDEBUGSCRIPT_OK;
}

xxdebugscript_status xxdebug_script_set_detach_on_success(xxdebug_script *s, int enabled)
{
    const xxdebugscript_target_ops *ops;
    if (!s) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if (s->running) return XXDEBUGSCRIPT_E_STATE;
    ops = s->target.ops;
    if (enabled && (!ops || ops->abi_version < 11 || !ops->detach)) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    s->detach_on_success = enabled != 0;
    return XXDEBUGSCRIPT_OK;
}

int xxdebug_script_stopped(const xxdebug_script *s)
{
    return s && s->stopped_by_script;
}

int xxdebug_script_detached(const xxdebug_script *s)
{
    return s && s->detached;
}

int xxdebug_script_exit_code(const xxdebug_script *s)
{
    return s ? s->exit_code : -1;
}

void xxdebug_script_free(xxdebug_script *s)
{
    int i;
    if (!s) return;
    /* Borrowed xxdebug targets outlive their script. Do not leave a poll
     * callback pointing at the freed script context. */
    if (s->poll && s->target.ops && s->target.ops->set_poll)
        (void)s->target.ops->set_poll(s->target.context, NULL, NULL);
    if (s->js) {
        options_free(s, &s->defaults);
        options_free(s, &s->overrides);
        for (i = 0; i < s->bp_count; i++)
            if (s->bps[i].used) {
                target_remove_breakpoint(s, s->bps[i].id);
                js_release(s->js, s->bps[i].cb);
                free(s->bps[i].api_name);
            }
        if (!js_is_undefined(s->create_cb)) js_release(s->js, s->create_cb);
        if (!js_is_undefined(s->step_cb)) js_release(s->js, s->step_cb);
        if (!js_is_undefined(s->input_cb)) js_release(s->js, s->input_cb);
        if (!js_is_undefined(s->exit_cb)) js_release(s->js, s->exit_cb);
        if (!js_is_undefined(s->output_cb)) js_release(s->js, s->output_cb);
        xxdebugscript_dotnet_free(s->dotnet);
        js_free(s->js);
    }
    for (i = 0; i < s->dump_count; i++) free(s->dumps[i].data);
    free(s->dumps);
    free(s->relocations);
    free(s->imports);
    free(s->bps);
    free(s->file);
    free(s->target_path);
    free(s->error);
    if (s->owns_target) xxdebugscript_target_dispose(&s->target);
    free(s);
}

void xxdebugscript_target_dispose(xxdebugscript_target *target)
{
    if (!target) return;
    if (target->ops && target->ops->destroy) target->ops->destroy(target->context);
    target->ops = NULL;
    target->context = NULL;
}
