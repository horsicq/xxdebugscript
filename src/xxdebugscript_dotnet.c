/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Shared PE/CLI metadata primitives for debugger scripts. No target code is run. */
#include "xxdebugscript_dotnet.h"
#include "xxdebugscript_dotnet_cil.h"
#include "xxdebugscript_resources.h"
#include <xxfclib/formats/executable/dotnet/xx_dotnet_inspect.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_reader.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_edit.h>
#include <xxfclib/io/xx_io.h>
#include <xxfclib/algo/sha/xx_sha.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define DN_MAX_IMAGE UINT32_C(0x10000000)
#define DN_MAX_META UINT32_C(0x1000000)
#define DN_MAX_ROWS UINT32_C(0x100000)
#define DN_MAX_STREAMS 128
#define DN_EXACT_MAX UINT64_C(0x1fffffffffffff)

typedef struct {
    uint32_t header, size, va, raw_size, raw, flags;
} DnSection;
typedef struct {
    uint32_t header, name_at, offset, at, size;
    char name[33];
} DnStream;
struct xxdebugscript_dotnet {
    JSCtx *js;
    const uint8_t *file;
    uint8_t *owned_file;
    size_t size;
    int parsed, editable, strip_strong_name;
    const char *failure;
    xx_io_device *device;
    xx_dotnet_inspection inspect;
    xx_pd_struct pd; /* The inspection borrows its cancellation object. */
    DnSection sections[96];
    unsigned section_count;
    DnStream streams[DN_MAX_STREAMS];
    unsigned stream_count;
    int strings, blobs, guids, users, tables;
    uint32_t opt, cli, meta, meta_size, file_align, section_align, version_size, header_end, header_grow;
    uint32_t rows[64], sizes[64], starts[64];
    unsigned string_width, blob_width, guid_width;
    JSVal image;
    xxdebugscript_dotnet_dumper_fn dumper;
    void *dumper_user;
};

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t aligned(uint64_t value, uint32_t alignment)
{
    return (value + alignment - 1) / alignment * alignment;
}
static int range(const xxdebugscript_dotnet *s, uint64_t off, uint64_t count)
{
    return off <= s->size && count <= s->size - off;
}
static JSVal fail(JSCtx *c, const char *why)
{
    return js_throw(c, "DotNet: %s", why);
}
static int bad(xxdebugscript_dotnet *s, const char *why)
{
    s->failure = why;
    return 0;
}
static void number(JSCtx *c, JSVal obj, const char *name, uint64_t value)
{
    js_set(c, obj, name, js_num((double)value));
}
static int property_uint(JSCtx *c, JSVal obj, const char *name, uint64_t maximum, uint64_t *out)
{
    JSVal value = js_get(c, obj, name);
    int ok = xxdebugscript_dotnet_uint(value, maximum, out);
    js_release(c, value);
    return ok;
}
int xxdebugscript_dotnet_uint(JSVal value, uint64_t maximum, uint64_t *out)
{
    double n;
    if (value.tag != JT_NUM) return 0;
    n = value.u.n;
    if (!isfinite(n) || n < 0 || n >= (double)DN_EXACT_MAX + 1.0 || floor(n) != n || n > (double)maximum) return 0;
    *out = (uint64_t)n;
    return 1;
}
const uint8_t *xxdebugscript_dotnet_data(const xxdebugscript_dotnet *s)
{
    return s->file;
}
size_t xxdebugscript_dotnet_size(const xxdebugscript_dotnet *s)
{
    return s->size;
}
int xxdebugscript_dotnet_ready(const xxdebugscript_dotnet *s)
{
    return s && s->parsed;
}
int xxdebugscript_dotnet_rva(const xxdebugscript_dotnet *s, uint32_t address, uint32_t count, size_t *offset)
{
    unsigned i;
    int found = 0;
    size_t result = 0;
    if (!s || !s->parsed || (uint64_t)address + count > UINT32_MAX) return 0;
    for (i = 0; i < s->section_count; ++i) {
        const DnSection *sec = &s->sections[i];
        if (address >= sec->va) {
            uint32_t d = address - sec->va;
            if (d <= sec->raw_size && count <= sec->raw_size - d) {
                if (found) return 0;
                result = (size_t)sec->raw + d;
                found = 1;
            }
        }
    }
    if (!found || !range(s, result, count)) return 0;
    *offset = result;
    return 1;
}
static int rva_parse(xxdebugscript_dotnet *s, uint32_t address, uint32_t count, uint32_t *offset)
{
    size_t value;
    int prior = s->parsed;
    s->parsed = 1;
    if (!xxdebugscript_dotnet_rva(s, address, count, &value)) {
        s->parsed = prior;
        return bad(s, "RVA is not uniquely file backed");
    }
    s->parsed = prior;
    *offset = (uint32_t)value;
    return 1;
}
static void clear(xxdebugscript_dotnet *s)
{
    if (s->js) js_release(s->js, s->image);
    s->image = js_undefined();
    xx_dotnet_inspect_free(&s->inspect);
    memset(&s->inspect, 0, sizeof(s->inspect));
    if (s->device) xx_io_close(s->device);
    s->device = NULL;
    s->parsed = 0;
    s->editable = 0;
    s->strip_strong_name = 0;
    s->section_count = 0;
    s->stream_count = 0;
    memset(s->rows, 0, sizeof(s->rows));
    memset(s->sizes, 0, sizeof(s->sizes));
    memset(s->starts, 0, sizeof(s->starts));
    s->strings = s->blobs = s->guids = s->users = s->tables = -1;
    s->failure = NULL;
}
xxdebugscript_dotnet *xxdebugscript_dotnet_create(JSCtx *js)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)calloc(1, sizeof(*s));
    if (s) {
        s->js = js;
        s->image = js_undefined();
        s->strings = s->blobs = s->guids = s->users = s->tables = -1;
    }
    return s;
}
void xxdebugscript_dotnet_set_dumper(xxdebugscript_dotnet *s, xxdebugscript_dotnet_dumper_fn fn, void *user)
{
    if (s) {
        s->dumper = fn;
        s->dumper_user = user;
    }
}
void xxdebugscript_dotnet_bind(xxdebugscript_dotnet *s, const uint8_t *file, size_t size)
{
    if (s) {
        clear(s);
        free(s->owned_file);
        s->owned_file = NULL;
        s->file = file;
        s->size = size;
    }
}
void xxdebugscript_dotnet_free(xxdebugscript_dotnet *s)
{
    if (s) {
        clear(s);
        free(s->owned_file);
        free(s);
    }
}

static int parse(xxdebugscript_dotnet *s, int editable, int require_aligned)
{
    uint32_t nt, count, opt_size, magic, dirs, header, at, i, j, max_raw, max_va, ver_end, tables_at, heaps;
    uint64_t next;
    s->pd = xx_pd_init();
#define REQUIRE(test, why)               \
    do {                                 \
        if (!(test)) return bad(s, why); \
    } while (0)
    REQUIRE(s->file && s->size >= 0x100 && s->size <= DN_MAX_IMAGE, "input size outside supported bound");
    REQUIRE(rd16(s->file) == 0x5a4d, "expected PE/CLI input");
    nt = rd32(s->file + 0x3c);
    REQUIRE(range(s, nt, 24) && rd32(s->file + nt) == 0x4550, "invalid PE signature");
    count = rd16(s->file + nt + 6);
    opt_size = rd16(s->file + nt + 20);
    s->opt = nt + 24;
    REQUIRE(count && count <= 96 && range(s, s->opt, opt_size) && opt_size >= 2, "unsupported PE headers");
    magic = rd16(s->file + s->opt);
    REQUIRE(magic == 0x10b || magic == 0x20b, "unsupported optional header");
    dirs = s->opt + (magic == 0x10b ? 96 : 112);
    REQUIRE(opt_size >= dirs - s->opt + 15 * 8 && rd32(s->file + dirs - 4) >= 15, "CLI directory missing");
    if (editable) REQUIRE(!rd32(s->file + dirs + 32) && !rd32(s->file + dirs + 36), "signed PE input is unsupported");
    s->file_align = rd32(s->file + s->opt + 36);
    s->section_align = rd32(s->file + s->opt + 32);
    REQUIRE(s->file_align >= 0x200 && s->file_align <= 0x10000 && !(s->file_align & (s->file_align - 1)) && s->section_align >= s->file_align &&
                !(s->section_align & (s->section_align - 1)),
            "invalid PE alignments");
    header = rd32(s->file + s->opt + 60);
    at = s->opt + opt_size;
    REQUIRE((uint64_t)at + count * 40 <= header && header <= s->size, "invalid PE header extent");
    max_raw = header;
    max_va = 0;
    for (i = 0; i < count; ++i) {
        DnSection *sec = &s->sections[i];
        const uint8_t *p = s->file + at + i * 40;
        sec->header = at + i * 40;
        sec->size = rd32(p + 8);
        sec->va = rd32(p + 12);
        sec->raw_size = rd32(p + 16);
        sec->raw = rd32(p + 20);
        sec->flags = rd32(p + 36);
        REQUIRE(sec->va >= max_va && sec->va % s->section_align == 0 && sec->raw_size % s->file_align == 0, "overlapping or unaligned PE sections");
        if (sec->raw_size) {
            REQUIRE(sec->raw >= max_raw && sec->raw % s->file_align == 0 && range(s, sec->raw, sec->raw_size), "invalid raw section range");
            max_raw = sec->raw + sec->raw_size;
        }
        next = (uint64_t)sec->va + (sec->size > sec->raw_size ? sec->size : sec->raw_size);
        REQUIRE(next <= UINT32_MAX, "PE virtual extent overflow");
        max_va = (uint32_t)next;
    }
    s->section_count = count;
    if (editable) {
        REQUIRE(max_raw == s->size, "PE overlays are unsupported");
        REQUIRE((uint64_t)s->sections[count - 1].raw + s->sections[count - 1].raw_size == s->size, "last PE section is not extendible");
    }
    REQUIRE(rd32(s->file + dirs + 14 * 8 + 4) >= 72 && rva_parse(s, rd32(s->file + dirs + 14 * 8), 72, &s->cli), "invalid CLI directory");
    REQUIRE(rd32(s->file + s->cli) >= 72, "invalid CLI header");
    if (editable) {
        uint32_t flags = rd32(s->file + s->cli + 16);
        REQUIRE((flags & 1) && !(flags & (UINT32_C(0xfffdfffc) & ~(s->strip_strong_name ? UINT32_C(8) : UINT32_C(0)))), "expected IL-only managed PE");
        if (s->strip_strong_name) {
            uint32_t rva = rd32(s->file + s->cli + 32), size = rd32(s->file + s->cli + 36), offset;
            REQUIRE((!rva && !size) || (rva && size && rva_parse(s, rva, size, &offset)), "invalid strong-name signature extent");
        } else REQUIRE(!rd32(s->file + s->cli + 32) && !rd32(s->file + s->cli + 36), "strong-name signed input is unsupported");
        for (i = 40; i < 72; i += 4) REQUIRE(!rd32(s->file + s->cli + i), "native CLR directories are unsupported");
    }
    s->meta_size = rd32(s->file + s->cli + 12);
    REQUIRE(s->meta_size >= 32 && s->meta_size <= DN_MAX_META, "invalid CLI metadata size");
    REQUIRE(rva_parse(s, rd32(s->file + s->cli + 8), s->meta_size, &s->meta), "metadata is not file backed");
    REQUIRE(rd32(s->file + s->meta) == UINT32_C(0x424a5342), "invalid metadata root");
    s->version_size = rd32(s->file + s->meta + 12);
    REQUIRE(s->version_size && s->version_size <= 0x100 && s->version_size % 4 == 0, "invalid metadata version extent");
    ver_end = s->meta + 16 + s->version_size;
    REQUIRE((uint64_t)ver_end + 4 <= (uint64_t)s->meta + s->meta_size, "truncated metadata directory");
    s->stream_count = rd16(s->file + ver_end + 2);
    at = ver_end + 4;
    REQUIRE(s->stream_count && s->stream_count <= DN_MAX_STREAMS, "metadata stream count exceeds bound");
    if (editable) REQUIRE(s->stream_count == 4 || s->stream_count == 5, "expected standard metadata streams");
    for (i = 0; i < s->stream_count; ++i) {
        DnStream *stream = &s->streams[i];
        uint32_t n = 0, end = s->meta + s->meta_size;
        REQUIRE(at <= end && end - at >= 9, "truncated metadata stream header");
        stream->header = at;
        stream->offset = rd32(s->file + at);
        stream->size = rd32(s->file + at + 4);
        stream->name_at = at + 8;
        while (n < 32 && stream->name_at + n < end && s->file[stream->name_at + n]) ++n;
        REQUIRE(n < 32 && stream->name_at + n < end, "invalid metadata stream name");
        memcpy(stream->name, s->file + stream->name_at, n);
        stream->name[n] = 0;
        REQUIRE(stream->offset <= s->meta_size && stream->size <= s->meta_size - stream->offset, "invalid metadata stream range");
        if (require_aligned) REQUIRE(stream->offset % 4 == 0, "unaligned metadata stream");
        stream->at = s->meta + stream->offset;
        next = (uint64_t)stream->name_at + aligned(n + 1, 4);
        REQUIRE(next <= end, "stream header exceeds metadata");
        at = (uint32_t)next;
        for (j = 0; j < i; ++j) REQUIRE(strcmp(stream->name, s->streams[j].name) != 0, "duplicate metadata stream");
        if (!strcmp(stream->name, "#Strings")) s->strings = (int)i;
        else if (!strcmp(stream->name, "#Blob")) s->blobs = (int)i;
        else if (!strcmp(stream->name, "#GUID")) s->guids = (int)i;
        else if (!strcmp(stream->name, "#US")) s->users = (int)i;
        else if (!strcmp(stream->name, "#~") || (!editable && !strcmp(stream->name, "#-"))) s->tables = (int)i;
    }
    s->header_end = at - s->meta;
    s->header_grow = s->users < 0 ? 12 : 0;
    REQUIRE(s->strings >= 0 && s->blobs >= 0 && s->guids >= 0 && s->tables >= 0, "required metadata stream missing");
    if (editable) REQUIRE(s->stream_count == (s->users < 0 ? 4U : 5U), "unexpected metadata streams");
    for (i = 0; i < s->stream_count; ++i) {
        DnStream *a = &s->streams[i];
        REQUIRE(a->at >= at, "metadata stream overlaps headers");
        for (j = i + 1; j < s->stream_count; ++j) {
            DnStream *b = &s->streams[j];
            REQUIRE((uint64_t)a->at + a->size <= b->at || (uint64_t)b->at + b->size <= a->at, "metadata streams overlap");
        }
    }
    REQUIRE(s->streams[s->tables].size >= 24, "truncated tables header");
    tables_at = s->streams[s->tables].at;
    heaps = s->file[tables_at + 6];
    if (editable) REQUIRE(!(heaps & ~7U), "unsupported heap flags");
    s->device = xx_io_mem_open_ro(s->file, s->size);
    REQUIRE(s->device, "cannot allocate metadata view");
    REQUIRE(xx_dotnet_inspect_analyze_from_device(&s->inspect, s->device, 0, &s->pd) && s->inspect.cli.bValid, "invalid .NET metadata tables");
    s->string_width = (unsigned)s->inspect.cli.nStringIndexSize;
    s->blob_width = (unsigned)s->inspect.cli.nBlobIndexSize;
    s->guid_width = (unsigned)s->inspect.cli.nGuidIndexSize;
    at = tables_at + 24;
    for (i = 0; i < 64; ++i) {
        uint32_t valid = rd32(s->file + tables_at + 8 + (i >= 32 ? 4 : 0));
        if ((valid >> (i & 31)) & 1) at += 4;
    }
    if (heaps & 0x40) at += 4;
    for (i = 0; i < 64; ++i) {
        s->rows[i] = s->inspect.cli.pRows[i];
        s->sizes[i] = (uint32_t)s->inspect.cli.pElementSize[i];
        s->starts[i] = at;
        REQUIRE(s->rows[i] <= DN_MAX_ROWS, "metadata table exceeds bound");
        if (editable) REQUIRE(i <= 44 || !s->rows[i], "unknown metadata table");
        next = (uint64_t)at + (uint64_t)s->rows[i] * s->sizes[i];
        REQUIRE(next <= (uint64_t)tables_at + s->streams[s->tables].size, "metadata rows exceed table stream");
        if (s->rows[i]) REQUIRE(s->sizes[i] && (uint64_t)s->inspect.cli.pTableOffset[i] == at, "inconsistent metadata table layout");
        at = (uint32_t)next;
    }
    if (editable) REQUIRE(s->rows[0] == 1 && s->rows[2] && s->rows[6], "missing managed code");
    s->parsed = 1;
    s->editable = editable;
    return 1;
#undef REQUIRE
}

static JSVal section_object(JSCtx *c, const DnSection *sec)
{
    JSVal obj = js_new_object(c);
    number(c, obj, "header", sec->header);
    number(c, obj, "size", sec->size);
    number(c, obj, "va", sec->va);
    number(c, obj, "rawSize", sec->raw_size);
    number(c, obj, "raw", sec->raw);
    number(c, obj, "flags", sec->flags);
    return obj;
}
static JSVal stream_object(JSCtx *c, const DnStream *st)
{
    JSVal obj = js_new_object(c);
    number(c, obj, "header", st->header);
    number(c, obj, "nameAt", st->name_at);
    number(c, obj, "offset", st->offset);
    number(c, obj, "at", st->at);
    number(c, obj, "size", st->size);
    js_set(c, obj, "name", js_str(c, st->name));
    return obj;
}
static unsigned coded_width(const xxdebugscript_dotnet *s, unsigned bits, const unsigned *tables, unsigned count)
{
    unsigned i;
    uint32_t limit = UINT32_C(1) << (16 - bits);
    for (i = 0; i < count; ++i)
        if (s->rows[tables[i]] >= limit) return 4;
    return 2;
}
static uint32_t column(const xxdebugscript_dotnet *s, uint32_t at, unsigned width)
{
    return width == 2 ? rd16(s->file + at) : rd32(s->file + at);
}
static uint32_t row_offset(const xxdebugscript_dotnet *s, unsigned table, uint32_t rid)
{
    return s->starts[table] + (rid - 1) * s->sizes[table];
}
static JSVal image_object(xxdebugscript_dotnet *s, int metadata_only)
{
    static const unsigned resolution[] = {0, 26, 35, 1}, tdorref[] = {2, 1, 27}, parent[] = {2, 1, 26, 6, 27};
    JSCtx *c = s->js;
    JSVal image = js_new_object(c), array, methods, fields, types, refs, members;
    uint32_t i, j, at;
    unsigned width;
    number(c, image, "fileSize", s->size);
    number(c, image, "meta", s->meta);
    number(c, image, "metaSize", s->meta_size);
    number(c, image, "opt", s->opt);
    number(c, image, "cli", s->cli);
    number(c, image, "fileAlign", s->file_align);
    number(c, image, "sectionAlign", s->section_align);
    number(c, image, "ver", s->version_size);
    number(c, image, "headerEnd", s->header_end);
    number(c, image, "headerGrow", s->header_grow);
    number(c, image, "streamCount", s->stream_count);
    number(c, image, "stringWidth", s->string_width);
    number(c, image, "blobWidth", s->blob_width);
    number(c, image, "guidWidth", s->guid_width);
    array = js_new_array(c);
    for (i = 0; i < 64; ++i) js_array_push(c, array, js_num(s->rows[i]));
    js_set(c, image, "rows", array);
    array = js_new_array(c);
    for (i = 0; i < 64; ++i) js_array_push(c, array, js_num(s->sizes[i]));
    js_set(c, image, "sizes", array);
    array = js_new_array(c);
    for (i = 0; i < 64; ++i) js_array_push(c, array, js_num(s->starts[i]));
    js_set(c, image, "starts", array);
    array = js_new_array(c);
    for (i = 0; i < s->section_count; ++i) {
        JSVal item = section_object(c, &s->sections[i]);
        js_array_push(c, array, item);
    }
    js_set(c, image, "sections", array);
    array = section_object(c, &s->sections[s->section_count - 1]);
    js_set(c, image, "last", array);
    array = js_new_array(c);
    for (i = 0; i < s->stream_count; ++i) {
        JSVal item = stream_object(c, &s->streams[i]);
        js_array_push(c, array, item);
    }
    js_set(c, image, "streams", array);
#define HEAP(name, index)                                                        \
    do {                                                                         \
        array = (index) >= 0 ? stream_object(c, &s->streams[index]) : js_null(); \
        js_set(c, image, name, array);                                           \
    } while (0)
    HEAP("strHeap", s->strings);
    HEAP("blobHeap", s->blobs);
    HEAP("usHeap", s->users);
    HEAP("guidHeap", s->guids);
#undef HEAP
    methods = js_new_array(c);
    fields = js_new_array(c);
    types = js_new_array(c);
    refs = js_new_array(c);
    members = js_new_array(c);
    js_array_push(c, methods, js_null());
    js_array_push(c, fields, js_null());
    js_array_push(c, types, js_null());
    js_array_push(c, refs, js_null());
    js_array_push(c, members, js_null());
    width = coded_width(s, 2, resolution, 4);
    for (i = 1; i <= s->rows[1]; ++i) {
        JSVal obj = js_new_object(c);
        at = row_offset(s, 1, i) + width;
        number(c, obj, "name", column(s, at, s->string_width));
        number(c, obj, "ns", column(s, at + s->string_width, s->string_width));
        js_array_push(c, refs, obj);
    }
    for (i = 1; i <= s->rows[4]; ++i) {
        JSVal obj = js_new_object(c);
        at = row_offset(s, 4, i);
        number(c, obj, "flags", rd16(s->file + at));
        number(c, obj, "name", column(s, at + 2, s->string_width));
        number(c, obj, "sig", column(s, at + 2 + s->string_width, s->blob_width));
        number(c, obj, "owner", 0);
        js_array_push(c, fields, obj);
    }
    for (i = 1; i <= s->rows[6]; ++i) {
        JSVal obj = js_new_object(c);
        at = row_offset(s, 6, i);
        number(c, obj, "rid", i);
        number(c, obj, "rva", rd32(s->file + at));
        number(c, obj, "impl", rd16(s->file + at + 4));
        number(c, obj, "flags", rd16(s->file + at + 6));
        number(c, obj, "name", column(s, at + 8, s->string_width));
        number(c, obj, "sig", column(s, at + 8 + s->string_width, s->blob_width));
        number(c, obj, "owner", 0);
        js_array_push(c, methods, obj);
    }
    width = coded_width(s, 2, tdorref, 3);
    for (i = 1; i <= s->rows[2]; ++i) {
        JSVal obj = js_new_object(c);
        at = row_offset(s, 2, i);
        number(c, obj, "name", column(s, at + 4, s->string_width));
        number(c, obj, "ns", column(s, at + 4 + s->string_width, s->string_width));
        at += 4 + 2 * s->string_width + width;
        number(c, obj, "field", column(s, at, (unsigned)s->inspect.cli.nFieldListSize));
        number(c, obj, "method", column(s, at + s->inspect.cli.nFieldListSize, (unsigned)s->inspect.cli.nMethodListSize));
        js_array_push(c, types, obj);
    }
    for (i = 1; i <= s->rows[2]; ++i) {
        JSVal obj = js_get_index(c, types, i), next_obj = i < s->rows[2] ? js_get_index(c, types, i + 1) : js_null();
        uint64_t first_f, first_m, next_f = s->rows[4] + 1, next_m = s->rows[6] + 1;
        if (s->rows[3]) next_f = s->rows[3] + 1;
        if (s->rows[5]) next_m = s->rows[5] + 1;
        if (!property_uint(c, obj, "field", UINT32_MAX, &first_f) || !property_uint(c, obj, "method", UINT32_MAX, &first_m) ||
            (i < s->rows[2] && (!property_uint(c, next_obj, "field", UINT32_MAX, &next_f) || !property_uint(c, next_obj, "method", UINT32_MAX, &next_m))) || !first_f ||
            first_f > next_f || next_f > (uint64_t)(s->rows[3] ? s->rows[3] : s->rows[4]) + 1 || !first_m || first_m > next_m ||
            next_m > (uint64_t)(s->rows[5] ? s->rows[5] : s->rows[6]) + 1) {
            js_release(c, obj);
            js_release(c, next_obj);
            fail(c, "invalid type member extents");
            goto error;
        }
        for (j = (uint32_t)first_f; j < next_f; ++j) {
            uint32_t rid = s->rows[3] ? column(s, row_offset(s, 3, j), (unsigned)s->inspect.cli.pIndexSize[4]) : j;
            JSVal field;
            if (!rid || rid > s->rows[4]) {
                js_release(c, obj);
                js_release(c, next_obj);
                fail(c, "invalid FieldPtr row");
                goto error;
            }
            field = js_get_index(c, fields, rid);
            {
                uint64_t owner;
                if (!property_uint(c, field, "owner", UINT32_MAX, &owner) || owner) {
                    js_release(c, field);
                    js_release(c, obj);
                    js_release(c, next_obj);
                    fail(c, "duplicate field ownership");
                    goto error;
                }
            }
            number(c, field, "owner", i);
            js_release(c, field);
        }
        for (j = (uint32_t)first_m; j < next_m; ++j) {
            uint32_t rid = s->rows[5] ? column(s, row_offset(s, 5, j), (unsigned)s->inspect.cli.pIndexSize[6]) : j;
            JSVal method;
            if (!rid || rid > s->rows[6]) {
                js_release(c, obj);
                js_release(c, next_obj);
                fail(c, "invalid MethodPtr row");
                goto error;
            }
            method = js_get_index(c, methods, rid);
            {
                uint64_t owner;
                if (!property_uint(c, method, "owner", UINT32_MAX, &owner) || owner) {
                    js_release(c, method);
                    js_release(c, obj);
                    js_release(c, next_obj);
                    fail(c, "duplicate method ownership");
                    goto error;
                }
            }
            number(c, method, "owner", i);
            js_release(c, method);
        }
        js_release(c, obj);
        js_release(c, next_obj);
    }
    /* List and Ptr tables must assign every actual definition exactly once. */
    for (i = 1; i <= s->rows[4]; ++i) {
        JSVal field = js_get_index(c, fields, i);
        uint64_t owner;
        int ok = property_uint(c, field, "owner", UINT32_MAX, &owner) && owner != 0;
        js_release(c, field);
        if (!ok) {
            fail(c, "unowned field definition");
            goto error;
        }
    }
    for (i = 1; i <= s->rows[6]; ++i) {
        JSVal method = js_get_index(c, methods, i);
        uint64_t owner;
        int ok = property_uint(c, method, "owner", UINT32_MAX, &owner) && owner != 0;
        js_release(c, method);
        if (!ok) {
            fail(c, "unowned method definition");
            goto error;
        }
    }
    width = coded_width(s, 3, parent, 5);
    for (i = 1; i <= s->rows[10]; ++i) {
        JSVal obj = js_new_object(c);
        at = row_offset(s, 10, i);
        number(c, obj, "parent", column(s, at, width));
        number(c, obj, "name", column(s, at + width, s->string_width));
        number(c, obj, "sig", column(s, at + width + s->string_width, s->blob_width));
        js_array_push(c, members, obj);
    }
    for (i = 1; !metadata_only && i <= s->rows[6]; ++i) {
        JSVal method = js_get_index(c, methods, i), ret;
        if (!s->editable && (rd16(s->file + row_offset(s, 6, i) + 4) & 7 || rd16(s->file + row_offset(s, 6, i) + 6) & 0x2000)) {
            number(c, method, "code", 0);
            number(c, method, "length", 0);
            number(c, method, "locals", 0);
            js_set(c, method, "extra", js_bool(0));
            array = js_new_array(c);
            js_set(c, method, "il", js_dup(array));
            js_set(c, method, "targets", array);
        } else {
            ret = xxdebugscript_dotnet_body(c, js_undefined(), 1, &method, s);
            js_release(c, ret);
        }
        js_release(c, method);
        if (js_has_exception(c)) goto error;
    }
    js_set(c, image, "methods", methods);
    js_set(c, image, "fields", fields);
    js_set(c, image, "types", types);
    js_set(c, image, "typeRefs", refs);
    js_set(c, image, "memberRefs", members);
    return image;
error:
    js_release(c, image);
    js_release(c, methods);
    js_release(c, fields);
    js_release(c, types);
    js_release(c, refs);
    js_release(c, members);
    return js_undefined();
}

static JSVal dn_open(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    int editable = 0, aligned_streams = 0, strip = 0;
    (void)self;
    if (argc > 3 || (argc && argv[0].tag != JT_BOOL) || (argc > 1 && argv[1].tag != JT_BOOL) || (argc > 2 && argv[2].tag != JT_BOOL))
        return fail(c, "open expects optional editable/aligned-stream/strip-strong-name booleans");
    if (argc) editable = argv[0].u.b;
    if (argc > 1) aligned_streams = argv[1].u.b;
    if (argc > 2) strip = argv[2].u.b;
    if (strip && !editable) return fail(c, "strong-name removal requires an editable view");
    clear(s);
    s->strip_strong_name = strip;
    if (!parse(s, editable, aligned_streams)) {
        const char *why = s->failure;
        clear(s);
        return fail(c, why ? why : "invalid .NET input");
    }
    s->image = image_object(s, 0);
    if (js_has_exception(c)) {
        clear(s);
        return js_undefined();
    }
    return js_dup(s->image);
}
static JSVal dn_open_metadata(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    (void)self;
    (void)argv;
    if (argc) return fail(c, "openMetadata expects no arguments");
    clear(s);
    if (!parse(s, 0, 0)) {
        const char *why = s->failure;
        clear(s);
        return fail(c, why ? why : "invalid .NET input");
    }
    s->image = image_object(s, 1);
    if (js_has_exception(c)) {
        clear(s);
        return js_undefined();
    }
    return js_dup(s->image);
}
JSVal xxdebugscript_dotnet_open_copy(xxdebugscript_dotnet *s, const uint8_t *bytes, size_t size, int argc, JSVal *argv, int metadata_only)
{
    uint8_t *copy;
    JSCtx *c = s->js;
    if (!bytes || size < 0x100 || size > DN_MAX_IMAGE) {
        clear(s);
        return fail(c, "buffer size outside supported bound");
    }
    copy = (uint8_t *)malloc(size);
    if (!copy) return fail(c, "cannot copy metadata input");
    memcpy(copy, bytes, size);
    clear(s);
    free(s->owned_file);
    s->owned_file = copy;
    s->file = copy;
    s->size = size;
    if (!metadata_only) return dn_open(c, js_undefined(), argc, argv, s);
    if (argc) return fail(c, "openBufferMetadata expects only a buffer");
    if (!parse(s, 0, 0)) {
        const char *why = s->failure;
        clear(s);
        return fail(c, why ? why : "invalid .NET input");
    }
    s->image = image_object(s, 1);
    if (js_has_exception(c)) {
        clear(s);
        return js_undefined();
    }
    return js_dup(s->image);
}

int xxdebugscript_dotnet_method_rva(const xxdebugscript_dotnet *s, uint32_t rid, uint32_t *rva)
{
    if (!s || !s->parsed || !rva || !rid || rid > s->rows[6]) return 0;
    *rva = rd32(s->file + row_offset(s, 6, rid));
    return 1;
}
int xxdebugscript_dotnet_native_body(xxdebugscript_dotnet *s, uint32_t rid, xx_dotnet_method_body *body)
{
    uint32_t rva, row;
    if (!body || !xxdebugscript_dotnet_method_rva(s, rid, &rva) || !rva) return 0;
    row = row_offset(s, 6, rid);
    if ((rd16(s->file + row + 4) & 7) || (rd16(s->file + row + 6) & 0x2000)) return 0;
    return xx_dotnet_inspect_method_body_ex(&s->inspect, rva, XX_DOTNET_METHOD_BODY_ALLOW_UNALIGNED_FAT, body) ? 1 : 0;
}

static JSVal dn_public_key_token(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    JSVal result;
    uint32_t row, index;
    int64_t offset;
    uint32_t size;
    uint8_t hash[20];
    unsigned i;
    (void)self;
    (void)argv;
    if (argc || !s->parsed || s->rows[32] > 1) return fail(c, "publicKeyToken requires an open assembly view");
    result = js_new_array(c);
    if (!s->rows[32]) return result;
    row = row_offset(s, 32, 1);
    index = column(s, row + 16, s->blob_width);
    if (!index) return result;
    if (!xx_dotnet_inspect_blob(&s->inspect, index, &offset, &size) || offset < 0 || !range(s, (uint64_t)offset, size)) {
        js_release(c, result);
        return fail(c, "invalid assembly public key");
    }
    if (!size) return result;
    if (!xx_sha1_memory(s->file + offset, size, hash)) {
        js_release(c, result);
        return fail(c, "cannot hash assembly public key");
    }
    for (i = 0; i < 8; ++i) js_array_push(c, result, js_num(hash[19 - i]));
    return result;
}

/* Enumerate all native schema string indices, including suffix-sharing aliases.
 * Scripts can then prove that an in-place identifier edit has no other users. */
static JSVal dn_string_references(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    uint64_t first, length, total = 0;
    unsigned table, column, matches = 0;
    uint32_t rid;
    JSVal result;
    (void)self;
    if (!s->parsed || argc != 2 || !xxdebugscript_dotnet_uint(argv[0], DN_MAX_META, &first) || !first || !xxdebugscript_dotnet_uint(argv[1], DN_MAX_META, &length) ||
        !length || first > s->streams[s->strings].size || length > s->streams[s->strings].size - first)
        return fail(c, "stringReferences expects a nonempty bounded #Strings index range");
    for (table = 0; table < 64; ++table) {
        total += s->rows[table];
        if (total > DN_MAX_ROWS) return fail(c, "too many metadata rows for string reference query");
    }
    result = js_new_array(c);
    for (table = 0; table < 64; ++table)
        for (rid = 1; rid <= s->rows[table]; ++rid) {
            xx_dotnet_metadata_row row;
            if (!xx_dotnet_inspect_decode_row(&s->inspect, table, rid, &row)) {
                js_release(c, result);
                return fail(c, "cannot enumerate metadata string references");
            }
            for (column = 0; column < row.count; ++column) {
                const xx_dotnet_metadata_column *item = &row.columns[column];
                JSVal ref;
                if (item->kind != XX_DOTNET_METADATA_STRING || !item->raw) continue;
                if (!item->valid || item->raw >= s->streams[s->strings].size || item->size >= s->streams[s->strings].size - item->raw ||
                    item->offset != (int64_t)s->streams[s->strings].at + item->raw || s->file[item->offset + item->size]) {
                    js_release(c, result);
                    return fail(c, "invalid or oversized referenced #Strings value");
                }
                if (item->raw >= first + length || (uint64_t)item->raw + item->size + 1 <= first) continue;
                if (++matches > 0x10000) {
                    js_release(c, result);
                    return fail(c, "too many metadata string references");
                }
                ref = js_new_object(c);
                number(c, ref, "table", table);
                number(c, ref, "rid", rid);
                number(c, ref, "index", item->raw);
                number(c, ref, "offset", (uint64_t)item->offset);
                js_set(c, ref, "column", js_str(c, item->name));
                js_array_push(c, result, ref);
            }
        }
    return result;
}
/* Validate native table columns and ordinary signature blobs without trusting
 * mutable script snapshots. This does not validate CIL or opaque attributes. */
static JSVal dn_validate_metadata(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    uint64_t total = 0;
    unsigned table;
    uint32_t rid;
    (void)self;
    (void)argv;
    if (!s->parsed || argc) return fail(c, "validateMetadata expects an open view and no arguments");
    for (table = 0; table < 64; ++table) {
        total += s->rows[table];
        if (total > DN_MAX_ROWS) return fail(c, "too many metadata rows for validation");
    }
    for (table = 0; table < 64; ++table)
        for (rid = 1; rid <= s->rows[table]; ++rid) {
            xx_dotnet_metadata_row row;
            if (!xx_dotnet_inspect_decode_row(&s->inspect, table, rid, &row) || !row.valid) return fail(c, "invalid metadata table column or signature");
        }
    return js_bool(1);
}
static JSVal dn_resources(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    (void)self;
    (void)argv;
    if (argc) return fail(c, "resources expects no arguments");
    return xxdebugscript_manifest_resources(c, s->file, s->size);
}
static JSVal dn_read(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t at, n, value = 0;
    unsigned i;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], DN_MAX_IMAGE, &at) || !xxdebugscript_dotnet_uint(argv[1], 8, &n) || !n || !range(s, at, n))
        return fail(c, "read range/width exceeds input");
    for (i = 0; i < n; ++i) value |= (uint64_t)s->file[at + i] << (i * 8);
    if (value > DN_EXACT_MAX) return fail(c, "read value exceeds exact numeric range");
    return js_num((double)value);
}
static JSVal dn_align(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t v, n, result;
    (void)self;
    (void)u;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], DN_EXACT_MAX, &v) || !xxdebugscript_dotnet_uint(argv[1], UINT32_MAX, &n) || !n || v > DN_EXACT_MAX - (n - 1))
        return fail(c, "invalid alignment arguments");
    result = (v + n - 1) / n * n;
    return js_num((double)result);
}
static int text_at(const xxdebugscript_dotnet *s, uint64_t at, const char *text, size_t length, uint64_t end)
{
    return at <= end && length < end - at && range(s, at, length + 1) && !memchr(text, 0, length) && !memcmp(s->file + at, text, length) && s->file[at + length] == 0;
}
static JSVal dn_ascii(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t at;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], DN_MAX_IMAGE, &at) || argv[1].tag != JT_STR) return fail(c, "ascii expects an offset and string");
    return js_bool(text_at(s, at, js_str_data(argv[1]), js_str_len(argv[1]), s->size));
}
static JSVal dn_rva(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t addr, count;
    size_t offset;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &addr) || !xxdebugscript_dotnet_uint(argv[1], UINT32_MAX, &count) ||
        !xxdebugscript_dotnet_rva((xxdebugscript_dotnet *)u, (uint32_t)addr, (uint32_t)count, &offset))
        return fail(c, "RVA is not uniquely file backed");
    return js_num((double)offset);
}
static int compressed_at(const xxdebugscript_dotnet *s, uint64_t at, uint64_t end, uint32_t *value, unsigned *width)
{
    uint8_t a;
    if (at >= end || end > s->size) return 0;
    a = s->file[at];
    *width = a < 0x80 ? 1 : a < 0xc0 ? 2 : a < 0xe0 ? 4 : 0;
    if (!*width || *width > end - at) return 0;
    if (*width == 1) *value = a;
    else if (*width == 2) *value = (uint32_t)(a & 0x3f) * 0x100 + s->file[at + 1];
    else *value = (uint32_t)(a & 0x1f) * 0x1000000 + (uint32_t)s->file[at + 1] * 0x10000 + (uint32_t)s->file[at + 2] * 0x100 + s->file[at + 3];
    return 1;
}
static JSVal dn_compressed(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t at, end;
    uint32_t value;
    unsigned width;
    JSVal obj;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], DN_MAX_IMAGE, &at) || !xxdebugscript_dotnet_uint(argv[1], DN_MAX_IMAGE, &end) ||
        !compressed_at((xxdebugscript_dotnet *)u, at, end, &value, &width))
        return fail(c, "invalid/truncated compressed integer");
    obj = js_new_object(c);
    number(c, obj, "value", value);
    number(c, obj, "size", width);
    return obj;
}
static int blob_at(xxdebugscript_dotnet *s, uint32_t index, uint32_t *at, uint32_t *size)
{
    int64_t offset;
    uint32_t length;
    /* Reuse the lower reader's canonical length and reserved-entry checks. */
    if (!s->parsed || s->blobs < 0 || !xx_dotnet_inspect_blob(&s->inspect, index, &offset, &length) || offset < 0 || (uint64_t)offset > UINT32_MAX ||
        !range(s, (uint64_t)offset, length))
        return 0;
    *at = (uint32_t)offset;
    *size = length;
    return 1;
}

static JSVal dn_blob(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t index;
    uint32_t at, size;
    JSVal obj;
    (void)self;
    if (argc != 1 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &index) || !blob_at((xxdebugscript_dotnet *)u, (uint32_t)index, &at, &size))
        return fail(c, "invalid blob index/extent");
    obj = js_new_object(c);
    number(c, obj, "at", at);
    number(c, obj, "size", size);
    return obj;
}
static int bytes_equal(JSCtx *c, const xxdebugscript_dotnet *s, uint32_t at, uint32_t size, JSVal array)
{
    int64_t length = js_array_length(c, array), i;
    uint64_t value;
    if (!js_is_array(array) || length < 0 || (uint64_t)length != size) return 0;
    for (i = 0; i < length; ++i) {
        JSVal item = js_get_index(c, array, i);
        int ok = xxdebugscript_dotnet_uint(item, 255, &value);
        js_release(c, item);
        if (!ok || s->file[at + i] != (uint8_t)value) return 0;
    }
    return 1;
}
static JSVal dn_signature(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t index;
    uint32_t at, size;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &index) || !js_is_array(argv[1])) return fail(c, "signature expects a blob index and byte array");
    if (!blob_at(s, (uint32_t)index, &at, &size)) return fail(c, "invalid signature blob");
    return js_bool(bytes_equal(c, s, at, size, argv[1]));
}
static JSVal dn_stream(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    unsigned i;
    size_t length;
    const char *name;
    (void)self;
    if (!s->parsed || argc < 1 || argc > 2 || argv[0].tag != JT_STR || (argc > 1 && argv[1].tag != JT_BOOL)) return fail(c, "stream expects a name and optional boolean");
    length = js_str_len(argv[0]);
    name = js_str_data(argv[0]);
    for (i = 0; i < s->stream_count; ++i)
        if (strlen(s->streams[i].name) == length && !memcmp(name, s->streams[i].name, length)) return stream_object(c, &s->streams[i]);
    return argc > 1 && argv[1].u.b ? js_null() : fail(c, "required metadata stream missing");
}
static JSVal dn_heap_name(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t at, size, index;
    (void)self;
    if (argc != 3 || argv[0].tag != JT_OBJ || !property_uint(c, argv[0], "at", DN_MAX_IMAGE, &at) || !property_uint(c, argv[0], "size", DN_MAX_IMAGE, &size) ||
        !range(s, at, size) || !xxdebugscript_dotnet_uint(argv[1], UINT32_MAX, &index) || argv[2].tag != JT_STR)
        return fail(c, "invalid heap-name arguments");
    return js_bool(index < size && text_at(s, at + index, js_str_data(argv[2]), js_str_len(argv[2]), at + size));
}
static int string_is(const xxdebugscript_dotnet *s, uint32_t index, JSVal value)
{
    const DnStream *heap;
    if (!s->parsed || s->strings < 0 || value.tag != JT_STR) return 0;
    heap = &s->streams[s->strings];
    return index < heap->size && text_at(s, (uint64_t)heap->at + index, js_str_data(value), js_str_len(value), (uint64_t)heap->at + heap->size);
}
static JSVal dn_string_is(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t index;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &index) || argv[1].tag != JT_STR) return fail(c, "stringIs expects an index and string");
    return js_bool(string_is((xxdebugscript_dotnet *)u, (uint32_t)index, argv[1]));
}
static JSVal dn_idx(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t table;
    (void)self;
    if (!s->parsed || argc != 1 || !xxdebugscript_dotnet_uint(argv[0], 63, &table)) return fail(c, "invalid metadata table index");
    return js_num(s->rows[table] >= 0x10000 ? 4 : 2);
}
static JSVal dn_coded(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t bits, table;
    int64_t length, i;
    unsigned result = 2;
    (void)self;
    if (!s->parsed || argc != 2 || !xxdebugscript_dotnet_uint(argv[0], 15, &bits) || !bits || !js_is_array(argv[1]) || (length = js_array_length(c, argv[1])) <= 0 ||
        length > 64)
        return fail(c, "invalid coded-index arguments");
    for (i = 0; i < length; ++i) {
        JSVal item = js_get_index(c, argv[1], i);
        int ok = xxdebugscript_dotnet_uint(item, 63, &table);
        js_release(c, item);
        if (!ok) return fail(c, "invalid coded-index table");
        if (s->rows[table] >= (UINT32_C(1) << (16 - (unsigned)bits))) result = 4;
    }
    return js_num(result);
}
static JSVal dn_row_size(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t table;
    (void)self;
    if (!s->parsed || argc != 1 || !xxdebugscript_dotnet_uint(argv[0], 63, &table) || !s->sizes[table]) return fail(c, "unsupported metadata table");
    return js_num(s->sizes[table]);
}
static JSVal dn_row(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t table, rid;
    (void)self;
    if (!s->parsed || argc != 2 || !xxdebugscript_dotnet_uint(argv[0], 63, &table) || !xxdebugscript_dotnet_uint(argv[1], 0xffffff, &rid) || !rid || rid > s->rows[table])
        return fail(c, "invalid metadata row");
    return js_num(row_offset(s, (unsigned)table, (uint32_t)rid));
}
static int token_rid(const xxdebugscript_dotnet *s, JSVal value, unsigned table, uint32_t *rid)
{
    uint64_t token;
    if (!s->parsed || !xxdebugscript_dotnet_uint(value, UINT32_MAX, &token) || (token >> 24) != table || !(token & 0xffffff) || (token & 0xffffff) > s->rows[table])
        return 0;
    *rid = (uint32_t)token & 0xffffff;
    return 1;
}
static JSVal dn_field_token(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint32_t rid;
    (void)self;
    if (argc != 1 || !token_rid((xxdebugscript_dotnet *)u, argv[0], 4, &rid)) return fail(c, "invalid field token");
    return js_num(rid);
}
static JSVal dn_method_token(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint32_t rid;
    (void)self;
    if (argc != 1 || !token_rid((xxdebugscript_dotnet *)u, argv[0], 6, &rid)) return fail(c, "invalid method token");
    return js_num(rid);
}
static JSVal dn_get_method(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint32_t rid;
    JSVal methods, result;
    (void)self;
    if (argc != 1 || !token_rid(s, argv[0], 6, &rid)) return fail(c, "invalid method token");
    methods = js_get(c, s->image, "methods");
    result = js_get_index(c, methods, rid);
    js_release(c, methods);
    {
        JSVal il = js_get(c, result, "il");
        int decoded = js_is_array(il);
        js_release(c, il);
        if (!decoded) {
            JSVal body = xxdebugscript_dotnet_body(c, js_undefined(), 1, &result, s);
            js_release(c, body);
            if (js_has_exception(c)) {
                js_release(c, result);
                return js_undefined();
            }
        }
    }
    return result;
}
static JSVal dn_method_span(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = u;
    uint32_t rid, rva;
    xx_dotnet_method_body body;
    JSVal result;
    (void)self;
    if (argc != 1 || !token_rid(s, argv[0], 6, &rid)) return fail(c, "methodSpan expects a MethodDef token");
    if (!xxdebugscript_dotnet_method_rva(s, rid, &rva) || !xxdebugscript_dotnet_native_body(s, rid, &body) || body.header_offset < 0 || body.code_offset < 0 ||
        (uint64_t)body.header_offset > s->size || body.total_size > s->size - (size_t)body.header_offset)
        return fail(c, "methodSpan requires a valid file-backed CIL body");
    result = js_new_object(c);
    number(c, result, "rva", rva);
    number(c, result, "headerOffset", (uint64_t)body.header_offset);
    number(c, result, "codeOffset", (uint64_t)body.code_offset);
    number(c, result, "codeSize", body.code_size);
    number(c, result, "totalSize", body.total_size);
    number(c, result, "localSignatureToken", body.local_signature_token);
    number(c, result, "flags", body.flags);
    number(c, result, "maxStack", body.max_stack);
    js_set(c, result, "initLocals", js_bool(body.init_locals));
    js_set(c, result, "hasExceptionHandlers", js_bool(body.has_exception_handlers));
    return result;
}
static int type_ref_is(const xxdebugscript_dotnet *s, uint32_t token, JSVal ns, JSVal name)
{
    static const unsigned resolution[] = {0, 26, 35, 1};
    uint32_t rid = token & 0xffffff, at;
    if (!s->parsed || (token >> 24) != 1 || !rid || rid > s->rows[1]) return 0;
    at = row_offset(s, 1, rid) + coded_width(s, 2, resolution, 4);
    return string_is(s, column(s, at, s->string_width), name) && string_is(s, column(s, at + s->string_width, s->string_width), ns);
}
static JSVal dn_type_ref_is(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t token;
    (void)self;
    if (argc != 3 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &token) || argv[1].tag != JT_STR || argv[2].tag != JT_STR)
        return fail(c, "invalid TypeRef arguments");
    return js_bool(type_ref_is((xxdebugscript_dotnet *)u, (uint32_t)token, argv[1], argv[2]));
}
static JSVal dn_coded_type_ref_is(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    uint64_t value;
    (void)self;
    if (argc != 3 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &value) || argv[1].tag != JT_STR || argv[2].tag != JT_STR)
        return fail(c, "invalid coded TypeRef arguments");
    return js_bool((value & 3) == 1 && value / 4 <= 0xffffff && type_ref_is((xxdebugscript_dotnet *)u, UINT32_C(0x1000000) + (uint32_t)(value / 4), argv[1], argv[2]));
}
static JSVal dn_member_is(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    static const unsigned parents[] = {2, 1, 26, 6, 27};
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t token;
    uint32_t rid, at, parent;
    unsigned width;
    (void)self;
    if (argc != 4 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &token) || argv[1].tag != JT_STR || argv[2].tag != JT_STR || argv[3].tag != JT_STR)
        return fail(c, "invalid MemberRef arguments");
    if (!s->parsed || (token >> 24) != 10 || !(rid = (uint32_t)token & 0xffffff) || rid > s->rows[10]) return js_bool(0);
    width = coded_width(s, 3, parents, 5);
    at = row_offset(s, 10, rid);
    parent = column(s, at, width);
    return js_bool((parent & 7) == 1 && type_ref_is(s, UINT32_C(0x1000000) + parent / 8, argv[1], argv[2]) &&
                   string_is(s, column(s, at + width, s->string_width), argv[3]));
}
static JSVal dn_same_blob(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t a, b;
    uint32_t aa, bb, as, bs;
    (void)self;
    if (argc != 2 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &a) || !xxdebugscript_dotnet_uint(argv[1], UINT32_MAX, &b) || !blob_at(s, (uint32_t)a, &aa, &as) ||
        !blob_at(s, (uint32_t)b, &bb, &bs))
        return fail(c, "invalid blob comparison");
    return js_bool(as == bs && !memcmp(s->file + aa, s->file + bb, as));
}
static JSVal dn_local_signature(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint64_t token;
    uint32_t rid, at, size, index;
    (void)self;
    if (!s->parsed || argc != 2 || argv[0].tag != JT_OBJ || !property_uint(c, argv[0], "locals", UINT32_MAX, &token) || !js_is_array(argv[1]))
        return fail(c, "invalid local signature arguments");
    rid = (uint32_t)token & 0xffffff;
    if ((token >> 24) != 0x11 || !rid || rid > s->rows[17]) return js_bool(0);
    index = column(s, row_offset(s, 17, rid), s->blob_width);
    if (!blob_at(s, index, &at, &size)) return fail(c, "invalid local signature blob");
    return js_bool(bytes_equal(c, s, at, size, argv[1]));
}
static JSVal dn_user_string(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    const DnStream *heap;
    uint64_t token;
    uint32_t index, length, i;
    unsigned prefix;
    JSVal result;
    (void)self;
    if (!s->parsed || s->users < 0 || argc != 1 || !xxdebugscript_dotnet_uint(argv[0], UINT32_MAX, &token) || (token >> 24) != 0x70)
        return fail(c, "invalid user-string token");
    heap = &s->streams[s->users];
    index = (uint32_t)token & 0xffffff;
    if (!index || index >= heap->size || !compressed_at(s, (uint64_t)heap->at + index, (uint64_t)heap->at + heap->size, &length, &prefix) || !length || !(length & 1) ||
        length > heap->size - index - prefix || s->file[heap->at + index + prefix + length - 1] > 1)
        return fail(c, "invalid user-string extent/flag");
    result = js_new_array(c);
    for (i = 0; i < length - 1; i += 2) js_array_push(c, result, js_num(rd16(s->file + heap->at + index + prefix + i)));
    return result;
}
static JSVal dn_user_string_is(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    JSVal units;
    uint16_t *expected;
    size_t count = 0, i;
    int equal = 1;
    if (argc != 2 || argv[1].tag != JT_STR) return fail(c, "userStringIs expects a token and string");
    if (!xx_dotnet_utf8_to_utf16((const uint8_t *)js_str_data(argv[1]), js_str_len(argv[1]), NULL, 0, &count)) return fail(c, "invalid comparison string");
    expected = malloc((count ? count : 1) * sizeof(*expected));
    if (!expected) return fail(c, "cannot allocate comparison string");
    if (!xx_dotnet_utf8_to_utf16((const uint8_t *)js_str_data(argv[1]), js_str_len(argv[1]), expected, count, &count)) {
        free(expected);
        return fail(c, "invalid comparison string");
    }
    units = dn_user_string(c, self, 1, argv, u);
    if (js_has_exception(c)) {
        free(expected);
        return units;
    }
    if (js_array_length(c, units) != (int64_t)count) equal = 0;
    for (i = 0; equal && i < count; ++i) {
        JSVal item = js_get_index(c, units, (uint32_t)i);
        equal = item.tag == JT_NUM && item.u.n == expected[i];
        js_release(c, item);
    }
    js_release(c, units);
    free(expected);
    return js_bool(equal);
}
static JSVal dn_user_pool(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    JSVal pool;
    uint32_t i;
    (void)self;
    (void)argv;
    if (!s->parsed || argc) return fail(c, "userStringPool requires an open image");
    pool = js_new_array(c);
    if (s->users < 0) {
        js_array_push(c, pool, js_num(0));
        return pool;
    }
    if (!s->streams[s->users].size || s->file[s->streams[s->users].at]) {
        js_release(c, pool);
        return fail(c, "invalid #US heap origin");
    }
    for (i = 0; i < s->streams[s->users].size; ++i) js_array_push(c, pool, js_num(s->file[s->streams[s->users].at + i]));
    return pool;
}
static JSVal dn_rebuild(JSCtx *c, JSVal self, int argc, JSVal *argv, void *u)
{
    xxdebugscript_dotnet *s = (xxdebugscript_dotnet *)u;
    uint8_t *pool = NULL, *library_output = NULL, *owned_output = NULL;
    size_t output_size = 0;
    int64_t length;
    uint32_t i;
    uint64_t value;
    const char *error = NULL;
    (void)self;
    if (!s->parsed || !s->editable || !s->dumper || argc != 1 || !js_is_array(argv[0]) || (length = js_array_length(c, argv[0])) <= 0 || length > DN_MAX_META)
        return fail(c, "rebuildUserStrings requires an editable image and bounded byte pool");
    pool = (uint8_t *)malloc((size_t)length);
    if (!pool) return fail(c, "cannot allocate user-string pool");
    for (i = 0; i < (uint32_t)length; ++i) {
        JSVal item = js_get_index(c, argv[0], i);
        int ok = xxdebugscript_dotnet_uint(item, 255, &value);
        js_release(c, item);
        if (!ok) {
            free(pool);
            return fail(c, "#US pool contains a non-byte value");
        }
        pool[i] = (uint8_t)value;
    }
    if (!xx_dotnet_rebuild_user_strings_ex(s->file, s->size, pool, (size_t)length, DN_MAX_IMAGE, s->strip_strong_name ? XX_DOTNET_EDIT_STRIP_STRONG_NAME : 0,
                                           &library_output, &output_size, &error)) {
        free(pool);
        return fail(c, error ? error : "cannot rebuild user-string metadata");
    }
    free(pool);
    /* The library's allocation can belong to another DLL/CRT. DUMPER takes
     * an application-malloc buffer, so transfer bytes, not its allocator. */
    owned_output = (uint8_t *)malloc(output_size);
    if (owned_output) memcpy(owned_output, library_output, output_size);
    xx_dotnet_edit_free(library_output);
    if (!owned_output) return fail(c, "cannot allocate rebuilt file");
    return s->dumper(s->dumper_user, owned_output, output_size);
}

void xxdebugscript_dotnet_install(xxdebugscript_dotnet *s)
{
    JSCtx *c = s->js;
    JSVal api = js_new_object(c), global = js_global(c);
#define METHOD(name, fn, n) js_def_method(c, api, name, fn, n, s)
    METHOD("openMetadata", dn_open_metadata, 0);
    METHOD("resources", dn_resources, 0);
    METHOD("userStringIs", dn_user_string_is, 2);
    METHOD("open", dn_open, 3);
    METHOD("publicKeyToken", dn_public_key_token, 0);
    METHOD("stringReferences", dn_string_references, 2);
    METHOD("validateMetadata", dn_validate_metadata, 0);
    METHOD("read", dn_read, 2);
    METHOD("align", dn_align, 2);
    METHOD("ascii", dn_ascii, 2);
    METHOD("rva", dn_rva, 2);
    METHOD("compressed", dn_compressed, 2);
    METHOD("stream", dn_stream, 2);
    METHOD("blob", dn_blob, 1);
    METHOD("signature", dn_signature, 2);
    METHOD("heapName", dn_heap_name, 3);
    METHOD("stringIs", dn_string_is, 2);
    METHOD("idx", dn_idx, 1);
    METHOD("coded", dn_coded, 2);
    METHOD("rowSize", dn_row_size, 1);
    METHOD("row", dn_row, 2);
    METHOD("fieldToken", dn_field_token, 1);
    METHOD("methodToken", dn_method_token, 1);
    METHOD("getMethod", dn_get_method, 1);
    METHOD("methodSpan", dn_method_span, 1);
    METHOD("typeRefIs", dn_type_ref_is, 3);
    METHOD("codedTypeRefIs", dn_coded_type_ref_is, 3);
    METHOD("memberIs", dn_member_is, 4);
    METHOD("sameBlob", dn_same_blob, 2);
    METHOD("localSignature", dn_local_signature, 2);
    METHOD("userString", dn_user_string, 1);
    METHOD("userUnits", dn_user_string, 1);
    METHOD("userStringPool", dn_user_pool, 0);
    METHOD("rebuildUserStrings", dn_rebuild, 1);
#undef METHOD
    xxdebugscript_dotnet_install_cil(s, c, api);
    js_set(c, global, "DotNet", api);
    js_release(c, global);
}
