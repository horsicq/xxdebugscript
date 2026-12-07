/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Shared bounded CIL readers and ECMA-335 user-string encoding for .ds scripts. */
#include "xxdebugscript_dotnet_cil.h"
#include <xxfclib/formats/executable/dotnet/xx_dotnet_cil.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_edit.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

#define CIL_LIMIT UINT32_C(0x1000000)
#define US_LIMIT UINT32_C(0x1000000)
#define EXACT_LIMIT UINT64_C(0x1fffffffffffff)

typedef struct {
    const uint8_t *bytes;
    size_t offset;
    uint32_t length;
} CilRange;

typedef xx_dotnet_cil_instruction CilInstruction;

static uint32_t little32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int property_uint(JSCtx *c, JSVal object, const char *name, uint64_t maximum, uint64_t *number)
{
    JSVal value;
    int ok;
    if (object.tag != JT_OBJ) return 0;
    value = js_get(c, object, name);
    ok = xxdebugscript_dotnet_uint(value, maximum, number);
    js_release(c, value);
    return ok;
}

static int array_length(JSCtx *c, JSVal array, uint64_t maximum, uint32_t *length)
{
    int64_t n;
    if (!js_is_array(array)) return 0;
    n = js_array_length(c, array);
    if (n < 0 || (uint64_t)n > maximum) return 0;
    *length = (uint32_t)n;
    return 1;
}

static int array_uint(JSCtx *c, JSVal array, uint32_t index, uint64_t maximum, uint64_t *number)
{
    JSVal value = js_get_index(c, array, index);
    int ok = xxdebugscript_dotnet_uint(value, maximum, number);
    js_release(c, value);
    return ok;
}

static int method_range(JSCtx *c, const xxdebugscript_dotnet *state, JSVal method, CilRange *range)
{
    uint64_t code, length;
    size_t size = xxdebugscript_dotnet_size(state);
    if (!xxdebugscript_dotnet_data(state) || !property_uint(c, method, "code", size, &code) || !property_uint(c, method, "length", CIL_LIMIT, &length) ||
        length > size - (size_t)code)
        return 0;
    range->bytes = xxdebugscript_dotnet_data(state) + (size_t)code;
    range->offset = (size_t)code;
    range->length = (uint32_t)length;
    return 1;
}

/* The JavaScript adapter only owns scratch storage and result conversion;
 * all instruction/branch validation is provided by xxfclib. */
static int decode_instruction(const CilRange *range, uint32_t offset, CilInstruction *ins, const char **error)
{
    xx_dotnet_cil_status status = xx_dotnet_cil_decode(range->bytes, range->length, offset, ins);
    if (status == XX_DOTNET_CIL_OK) return 1;
    *error = xx_dotnet_cil_status_string(status);
    return 0;
}

static uint8_t *boundaries(const CilRange *range, const char **error)
{
    xx_dotnet_cil_status status;
    uint8_t *bits = (uint8_t *)malloc(range->length ? range->length : 1);
    if (!bits) {
        *error = "cannot allocate CIL boundary map";
        return NULL;
    }
    status = xx_dotnet_cil_validate(range->bytes, range->length, bits, range->length);
    if (status == XX_DOTNET_CIL_OK) return bits;
    *error = xx_dotnet_cil_status_string(status);
    free(bits);
    return NULL;
}

static JSVal decode_method(JSCtx *c, const xxdebugscript_dotnet *state, JSVal method)
{
    CilRange range;
    CilInstruction ins;
    JSVal list, targets;
    uint8_t *bits;
    uint32_t at = 0;
    const char *error = NULL;
    if (!method_range(c, state, method, &range)) return js_throw(c, "DotNet: invalid CIL method range");
    bits = boundaries(&range, &error);
    if (!bits) return js_throw(c, "DotNet: %s", error);
    free(bits);
    list = js_new_array(c);
    targets = js_new_array(c);
    while (at < range.length) {
        JSVal entry;
        uint32_t i;
        if (!decode_instruction(&range, at, &ins, &error)) {
            js_release(c, list);
            js_release(c, targets);
            return js_throw(c, "DotNet: %s", error);
        }
        entry = js_new_object(c);
        js_set(c, entry, "at", js_num(ins.offset));
        js_set(c, entry, "op", js_num(ins.opcode));
        js_set(c, entry, "width", js_num(ins.width));
        js_set(c, entry, "value", js_num(ins.value));
        js_array_push(c, list, entry);
        for (i = 0; i < ins.target_count; ++i) {
            int64_t target;
            xx_dotnet_cil_status status = xx_dotnet_cil_target(range.bytes, range.length, at, i, &target);
            if (status != XX_DOTNET_CIL_OK) {
                js_release(c, list);
                js_release(c, targets);
                return js_throw(c, "DotNet: %s", xx_dotnet_cil_status_string(status));
            }
            js_array_push(c, targets, js_num((double)target));
        }
        at += ins.width;
    }
    js_set(c, method, "targets", targets);
    return list;
}

static JSVal cil_op_width(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    uint64_t op;
    (void)self;
    (void)user;
    if (argc != 2 || !xxdebugscript_dotnet_uint(args[0], 0xff, &op) || args[1].tag != JT_BOOL)
        return js_throw(c, "DotNet.opWidth expects an opcode byte and a boolean prefix flag");
    return js_num(xx_dotnet_cil_operand_width((unsigned)op, args[1].u.b != 0));
}

static JSVal cil_code_read(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint64_t offset, width, value = 0;
    unsigned i;
    (void)self;
    if (argc != 3 || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) || !xxdebugscript_dotnet_uint(args[1], range.length, &offset) ||
        !xxdebugscript_dotnet_uint(args[2], 8, &width) || width == 0 || width > range.length - offset)
        return js_throw(c, "DotNet: method operand exceeds CIL body or invalid read width");
    for (i = 0; i < width; ++i) value |= (uint64_t)range.bytes[(size_t)offset + i] << (i * 8);
    if (value > EXACT_LIMIT) return js_throw(c, "DotNet: CIL integer exceeds exact JavaScript range");
    return js_num((double)value);
}

static JSVal cil_instructions(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    (void)self;
    if (argc != 1) return js_throw(c, "DotNet.instructions expects a method");
    return decode_method(c, (xxdebugscript_dotnet *)user, args[0]);
}

JSVal xxdebugscript_dotnet_body(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    xxdebugscript_dotnet *state = (xxdebugscript_dotnet *)user;
    const uint8_t *file = xxdebugscript_dotnet_data(state);
    JSVal method, il;
    size_t at;
    uint64_t rva, impl, attributes;
    uint32_t flags, header, length, locals = 0;
    (void)self;
    if (argc != 1 || args[0].tag != JT_OBJ || !file || !property_uint(c, args[0], "rva", UINT32_MAX, &rva))
        return js_throw(c, "DotNet.body expects a bound method with an RVA");
    method = args[0];
    if (!rva) {
        js_set(c, method, "code", js_num(0));
        js_set(c, method, "length", js_num(0));
        js_set(c, method, "extra", js_bool(0));
        js_set(c, method, "locals", js_num(0));
        js_set(c, method, "targets", js_new_array(c));
        js_set(c, method, "il", js_new_array(c));
        return js_undefined();
    }
    if (!property_uint(c, method, "impl", UINT16_MAX, &impl) || !property_uint(c, method, "flags", UINT16_MAX, &attributes) || (impl & 7) || (attributes & 0x2000))
        return js_throw(c, "DotNet: native/unmanaged method is unsupported");
    if (!xxdebugscript_dotnet_rva(state, (uint32_t)rva, 1, &at)) return js_throw(c, "DotNet: CIL header RVA is not file backed");
    flags = file[at];
    if ((flags & 3) == 2) {
        header = 1;
        length = flags >> 2;
        flags = 2;
    } else {
        if ((flags & 3) != 3 || !xxdebugscript_dotnet_rva(state, (uint32_t)rva, 12, &at)) return js_throw(c, "DotNet: invalid CIL header");
        flags = file[at] | ((uint32_t)file[at + 1] << 8);
        header = (flags >> 12) * 4;
        if (header < 12 || header > 60) return js_throw(c, "DotNet: invalid fat CIL header");
        length = little32(file + at + 4);
        locals = little32(file + at + 8);
    }
    if (length > CIL_LIMIT || !xxdebugscript_dotnet_rva(state, (uint32_t)rva, header + length, &at))
        return js_throw(c, "DotNet: CIL method exceeds bound or raw-backed range");
    js_set(c, method, "code", js_num((double)(at + header)));
    js_set(c, method, "length", js_num(length));
    js_set(c, method, "extra", js_bool((flags & 8) != 0));
    js_set(c, method, "locals", js_num(locals));
    il = decode_method(c, state, method);
    if (js_has_exception(c)) {
        js_release(c, il);
        return js_undefined();
    }
    js_set(c, method, "il", il);
    return js_undefined();
}

static JSVal cil_match(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint32_t length, i;
    int equal = 1;
    (void)self;
    if (argc != 2 || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) || !array_length(c, args[1], CIL_LIMIT, &length))
        return js_throw(c, "DotNet.match expects a method and a byte/wildcard array");
    if (range.length != length) return js_bool(0);
    for (i = 0; i < length; ++i) {
        JSVal value = js_get_index(c, args[1], i);
        uint64_t byte;
        if (value.tag == JT_NUM && value.u.n == -1) {
            js_release(c, value);
            continue;
        }
        if (!xxdebugscript_dotnet_uint(value, 0xff, &byte)) {
            js_release(c, value);
            return js_throw(c, "DotNet: invalid match byte or wildcard");
        }
        if (range.bytes[i] != byte) equal = 0;
        js_release(c, value);
    }
    return js_bool(equal);
}

static JSVal cil_utf16(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    uint32_t input_length, i;
    uint64_t start, length, value;
    uint8_t *bytes = NULL;
    uint16_t *units = NULL;
    size_t count = 0;
    JSVal result;
    (void)self;
    (void)user;
    if (argc != 3 || !array_length(c, args[0], US_LIMIT, &input_length) || !xxdebugscript_dotnet_uint(args[1], input_length, &start) ||
        !xxdebugscript_dotnet_uint(args[2], input_length - start, &length))
        return js_throw(c, "DotNet.utf16 expects a UTF8 byte array and a valid range");
    if (length) {
        bytes = (uint8_t *)malloc((size_t)length);
        if (!bytes) return js_throw(c, "DotNet: cannot allocate UTF8 buffer");
    }
    for (i = 0; i < length; ++i) {
        if (!array_uint(c, args[0], (uint32_t)start + i, 0xff, &value)) {
            free(bytes);
            return js_throw(c, "DotNet: invalid UTF8 byte value");
        }
        bytes[i] = (uint8_t)value;
    }
    if (!xx_dotnet_utf8_to_utf16(bytes, (size_t)length, NULL, 0, &count)) {
        free(bytes);
        return js_throw(c, "DotNet: noncanonical or truncated UTF8 string");
    }
    if (count) {
        units = (uint16_t *)malloc(count * sizeof(*units));
        if (!units) {
            free(bytes);
            return js_throw(c, "DotNet: cannot allocate UTF16 buffer");
        }
        if (!xx_dotnet_utf8_to_utf16(bytes, (size_t)length, units, count, &count)) {
            free(bytes);
            free(units);
            return js_throw(c, "DotNet: invalid UTF8 conversion");
        }
    }
    free(bytes);
    result = js_new_array(c);
    for (i = 0; i < count; ++i) js_array_push(c, result, js_num(units[i]));
    free(units);
    return result;
}

static JSVal cil_append_string(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    uint32_t offset, length, i;
    uint64_t value;
    uint16_t *units = NULL;
    uint8_t *encoded = NULL;
    size_t encoded_size = 0;
    (void)self;
    (void)user;
    if (argc != 2 || !array_length(c, args[0], US_LIMIT - 1, &offset) || !array_length(c, args[1], (US_LIMIT - 2) / 2, &length))
        return js_throw(c, "DotNet.appendString expects a #US byte array and UTF16 units");
    if (!offset || !array_uint(c, args[0], 0, 0xff, &value) || value != 0) return js_throw(c, "DotNet: #US pool must begin with its reserved zero byte");
    for (i = 0; i < offset; ++i)
        if (!array_uint(c, args[0], i, 0xff, &value)) return js_throw(c, "DotNet: invalid #US pool byte");
    if (length) {
        units = (uint16_t *)malloc((size_t)length * sizeof(*units));
        if (!units) return js_throw(c, "DotNet: cannot allocate UTF16 buffer");
    }
    for (i = 0; i < length; ++i) {
        if (!array_uint(c, args[1], i, 0xffff, &value)) {
            free(units);
            return js_throw(c, "DotNet: invalid UTF16 unit");
        }
        units[i] = (uint16_t)value;
    }
    if (!xx_dotnet_us_encode(units, length, NULL, 0, &encoded_size) || encoded_size > US_LIMIT - offset) {
        free(units);
        return js_throw(c, "DotNet: #US heap exceeds token bound");
    }
    encoded = (uint8_t *)malloc(encoded_size);
    if (!encoded) {
        free(units);
        return js_throw(c, "DotNet: cannot allocate #US entry");
    }
    if (!xx_dotnet_us_encode(units, length, encoded, encoded_size, &encoded_size)) {
        free(units);
        free(encoded);
        return js_throw(c, "DotNet: invalid #US encoding");
    }
    free(units);
    /* All caller values and the encoded entry are valid before pool mutation. */
    for (i = 0; i < encoded_size; ++i) js_array_push(c, args[0], js_num(encoded[i]));
    free(encoded);
    return js_num((double)(UINT32_C(0x70000000) + offset));
}

/* Same-size rewrites may remain inside protected regions, but never consume a
 * region boundary. Read the canonical MethodDef/header/EH bytes rather than
 * accepting mutable snapshot flags or method ranges as authority. */
static int unchanged_eh_span(JSCtx *c, xxdebugscript_dotnet *state, JSVal method, const CilRange *range, const uint8_t *bits, uint32_t start, uint32_t end,
                             const char **error)
{
    const uint8_t *file = xxdebugscript_dotnet_data(state);
    xx_dotnet_method_body body;
    uint64_t rid;
    size_t at, limit;
    uint32_t original_rva;
    unsigned sections = 0, total = 0;
    if (!property_uint(c, method, "rid", 0xffffff, &rid) || !rid || !xxdebugscript_dotnet_method_rva(state, (uint32_t)rid, &original_rva) ||
        !xxdebugscript_dotnet_native_body(state, (uint32_t)rid, &body) || body.header_offset < 0 || body.code_offset < 0 || (uint64_t)body.code_offset != range->offset ||
        body.code_size != range->length || (uint64_t)body.header_offset > xxdebugscript_dotnet_size(state) ||
        body.total_size > xxdebugscript_dotnet_size(state) - (size_t)body.header_offset) {
        *error = "replacement method differs from the original MethodDef body";
        return 0;
    }
    if (!(body.flags & 8)) return 1;
    limit = (size_t)body.header_offset + body.total_size;
    at = range->offset + range->length;
    at += (4 - ((original_rva + at - (size_t)body.header_offset) & 3)) & 3;
    for (;;) {
        unsigned kind, width, count, i;
        uint32_t length;
        if (++sections > 64 || at > limit || limit - at < 4) {
            *error = "invalid or excessive exception sections";
            return 0;
        }
        kind = file[at];
        width = kind & 0x40 ? 24u : 12u;
        length = kind & 0x40 ? (uint32_t)file[at + 1] | (uint32_t)file[at + 2] << 8 | (uint32_t)file[at + 3] << 16 : file[at + 1];
        if ((kind & 0x3f) != 1 || length < 4 || length > limit - at || (length - 4) % width || (!(kind & 0x40) && (file[at + 2] || file[at + 3]))) {
            *error = "unsupported or malformed exception section";
            return 0;
        }
        count = (length - 4) / width;
        if (!count || count > 4096 - total) {
            *error = "invalid exception clause count";
            return 0;
        }
        total += count;
        for (i = 0; i < count; ++i) {
            const uint8_t *p = file + at + 4 + i * width;
            uint32_t flags, tries, try_length, handler, handler_length, filter, boundaries[5];
            unsigned j, n = 4;
            if (width == 24) {
                flags = little32(p);
                tries = little32(p + 4);
                try_length = little32(p + 8);
                handler = little32(p + 12);
                handler_length = little32(p + 16);
                filter = little32(p + 20);
            } else {
                flags = p[0] | (uint32_t)p[1] << 8;
                tries = p[2] | (uint32_t)p[3] << 8;
                try_length = p[4];
                handler = p[5] | (uint32_t)p[6] << 8;
                handler_length = p[7];
                filter = little32(p + 8);
            }
            if ((flags != 0 && flags != 1 && flags != 2 && flags != 4) || !try_length || tries >= range->length || try_length > range->length - tries ||
                !handler_length || handler >= range->length || handler_length > range->length - handler) {
                *error = "invalid exception clause extent or flags";
                return 0;
            }
            boundaries[0] = tries;
            boundaries[1] = tries + try_length;
            boundaries[2] = handler;
            boundaries[3] = handler + handler_length;
            if (flags == 1) {
                if (filter >= handler) {
                    *error = "invalid exception filter offset";
                    return 0;
                }
                boundaries[n++] = filter;
            }
            for (j = 0; j < n; ++j) {
                uint32_t point = boundaries[j];
                if ((point < range->length && !bits[point]) || (point > start && point < end)) {
                    *error = "exception region boundary enters replacement interior";
                    return 0;
                }
            }
        }
        at += length;
        if (!(kind & 0x80)) break;
        at += (4 - ((original_rva + at - (size_t)body.header_offset) & 3)) & 3;
    }
    return 1;
}

static JSVal cil_safe_span(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint64_t start, end, target;
    uint32_t count, i;
    JSVal extra, targets;
    uint8_t *bits;
    const char *error = NULL;
    (void)self;
    if ((argc != 3 && argc != 4) || (argc == 4 && args[3].tag != JT_BOOL) || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) ||
        !xxdebugscript_dotnet_uint(args[1], range.length, &start) || !xxdebugscript_dotnet_uint(args[2], range.length, &end) || start >= end)
        return js_throw(c, "DotNet: invalid replacement span");
    extra = js_get(c, args[0], "extra");
    if (extra.tag != JT_BOOL || (extra.u.b && !(argc == 4 && args[3].u.b))) {
        js_release(c, extra);
        return js_throw(c, "DotNet: exception sections are outside this bounded profile");
    }
    js_release(c, extra);
    targets = js_get(c, args[0], "targets");
    if (!array_length(c, targets, CIL_LIMIT, &count)) {
        js_release(c, targets);
        return js_throw(c, "DotNet: invalid method branch targets");
    }
    for (i = 0; i < count; ++i) {
        if (!array_uint(c, targets, i, range.length, &target) || (target > start && target < end)) {
            js_release(c, targets);
            return js_throw(c, "DotNet: branch enters replacement interior");
        }
    }
    js_release(c, targets);
    /* Revalidate original bytes rather than trusting mutable snapshot targets. */
    bits = (uint8_t *)malloc(range.length ? range.length : 1);
    if (!bits) return js_throw(c, "DotNet: cannot allocate CIL boundary map");
    {
        xx_dotnet_cil_status status = xx_dotnet_cil_safe_span(range.bytes, range.length, (uint32_t)start, (uint32_t)end, bits, range.length);
        if (status == XX_DOTNET_CIL_OK && argc == 4 && args[3].u.b &&
            !unchanged_eh_span(c, (xxdebugscript_dotnet *)user, args[0], &range, bits, (uint32_t)start, (uint32_t)end, &error)) {
            free(bits);
            return js_throw(c, "DotNet: %s", error);
        }
        free(bits);
        if (status != XX_DOTNET_CIL_OK) {
            error = xx_dotnet_cil_status_string(status);
            return js_throw(c, "DotNet: %s", error);
        }
    }
    return js_undefined();
}

static JSVal cil_integer(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint64_t op, at, value;
    (void)self;
    if (argc != 2 || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) || !property_uint(c, args[1], "op", 0xffff, &op))
        return js_throw(c, "DotNet.integer expects a method and instruction");
    if (op >= 0x15 && op <= 0x1e) return js_num((double)((int)op - 0x16));
    if (op == 0x1f) {
        uint32_t byte;
        if (!property_uint(c, args[1], "at", range.length, &at) || at >= range.length || range.length - at < 2)
            return js_throw(c, "DotNet: short integer exceeds method");
        byte = range.bytes[(size_t)at + 1];
        return js_num(byte >= 0x80 ? (double)((int)byte - 0x100) : byte);
    }
    if (op == 0x20) {
        if (!property_uint(c, args[1], "value", UINT32_MAX, &value)) return js_throw(c, "DotNet: invalid Int32 value");
        return js_num(value >= UINT32_C(0x80000000) ? (double)((int64_t)value - INT64_C(0x100000000)) : (double)value);
    }
    return js_null();
}

static JSVal cil_branch_target(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint64_t at, op, width;
    int64_t target;
    const char *error = NULL;
    uint8_t *bits;
    (void)self;
    if (argc != 2 || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) || !property_uint(c, args[1], "at", range.length, &at) ||
        !property_uint(c, args[1], "op", 0xff, &op) || !xx_dotnet_cil_is_branch((uint32_t)op) || !property_uint(c, args[1], "width", 5, &width) ||
        (width != 2 && width != 5) || width > range.length - at || (uint32_t)xx_dotnet_cil_operand_width((unsigned)op, false) != width - 1)
        return js_throw(c, "DotNet: invalid relative branch instruction");
    {
        xx_dotnet_cil_status status = xx_dotnet_cil_target(range.bytes, range.length, (uint32_t)at, 0, &target);
        if (status != XX_DOTNET_CIL_OK) return js_throw(c, "DotNet: %s", xx_dotnet_cil_status_string(status));
    }
    bits = boundaries(&range, &error);
    if (!bits) return js_throw(c, "DotNet: %s", error);
    if (target < 0 || target >= range.length || !bits[(size_t)target]) {
        free(bits);
        return js_throw(c, "DotNet: branch target is not an instruction boundary");
    }
    free(bits);
    return js_num((double)target);
}

static JSVal cil_local_index(JSCtx *c, JSVal self, int argc, JSVal *args, void *user)
{
    CilRange range;
    uint64_t at, op;
    uint32_t width = 0, prefix = 1;
    int store;
    (void)self;
    if (argc != 3 || args[2].tag != JT_BOOL || !method_range(c, (xxdebugscript_dotnet *)user, args[0], &range) || !property_uint(c, args[1], "op", 0xffff, &op))
        return js_throw(c, "DotNet.localIndex expects a method, instruction and boolean store flag");
    store = args[2].u.b;
    if (store && op >= 0x0a && op <= 0x0d) return js_num((double)(op - 0x0a));
    if ((store && op == 0x13) || (!store && op == 0x12)) width = 1;
    if ((store && op == 0xfe0e) || (!store && op == 0xfe0d)) {
        width = 2;
        prefix = 2;
    }
    if (!width) return js_num(-1);
    if (!property_uint(c, args[1], "at", range.length, &at) || prefix + width > range.length - at) return js_throw(c, "DotNet: local variable operand exceeds method");
    return js_num(range.bytes[(size_t)at + prefix] + (width == 2 ? (uint32_t)range.bytes[(size_t)at + prefix + 1] * 0x100 : 0));
}

void xxdebugscript_dotnet_install_cil(xxdebugscript_dotnet *state, JSCtx *c, JSVal api)
{
    js_def_method(c, api, "opWidth", cil_op_width, 2, state);
    js_def_method(c, api, "codeRead", cil_code_read, 3, state);
    js_def_method(c, api, "instructions", cil_instructions, 1, state);
    js_def_method(c, api, "body", xxdebugscript_dotnet_body, 1, state);
    js_def_method(c, api, "match", cil_match, 2, state);
    js_def_method(c, api, "utf16", cil_utf16, 3, state);
    js_def_method(c, api, "appendString", cil_append_string, 2, state);
    js_def_method(c, api, "safeSpan", cil_safe_span, 3, state);
    js_def_method(c, api, "integer", cil_integer, 2, state);
    js_def_method(c, api, "branchTarget", cil_branch_target, 2, state);
    js_def_method(c, api, "localIndex", cil_local_index, 3, state);
}
