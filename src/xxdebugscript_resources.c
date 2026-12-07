/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Bounded metadata/resource readers and extraction output shared by .ds scripts. */
#include "xxdebugscript_resources.h"
#include <xxfclib/formats/executable/dotnet/xx_dotnet_reader.h>
#include <xxfclib/formats/executable/dotnet/xx_dotnet_edit.h>
#include <xxfclib/io/xx_io.h>
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif

#define RESOURCE_LIMIT 0x10000u
#define IMAGE_LIMIT 0x10000000u
static uint32_t r32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint32_t idx(const uint8_t *p, int width)
{
    return width == 2 ? (uint32_t)p[0] | (uint32_t)p[1] << 8 : r32(p);
}
static int extent(size_t size, uint64_t at, uint64_t n)
{
    return at <= size && n <= size - at;
}
static void number(JSCtx *c, JSVal obj, const char *key, uint64_t value)
{
    js_set(c, obj, key, js_num((double)value));
}
static int inspect(const uint8_t *data, size_t size, xx_io_device **device, xx_dotnet_inspection *view, xx_pd_struct *pd)
{
    if (!data || size > IMAGE_LIMIT || size < 0x40) return 0;
    *device = xx_io_mem_open_ro(data, size);
    return *device && xx_dotnet_inspect_analyze_from_device(view, *device, 0, pd) && view->bIsNet && view->cli.bValid;
}
static int heap_text(const uint8_t *data, size_t size, const xx_dotnet_inspection *v, uint32_t index, const char **text, size_t *length)
{
    const uint8_t *end;
    size_t units;
    if (v->cli.nStringsOffset < 0 || v->cli.nStringsSize <= 0 || index >= (uint64_t)v->cli.nStringsSize ||
        !extent(size, (uint64_t)v->cli.nStringsOffset, (uint64_t)v->cli.nStringsSize))
        return 0;
    *text = (const char *)data + v->cli.nStringsOffset + index;
    end = memchr(*text, 0, (size_t)v->cli.nStringsSize - index);
    if (!end) return 0;
    *length = (size_t)(end - (const uint8_t *)*text);
    return *length <= RESOURCE_LIMIT && xx_dotnet_utf8_to_utf16((const uint8_t *)*text, *length, NULL, 0, &units);
}
static int mapped(xx_dotnet_inspection *v, size_t size, uint32_t rva, uint32_t n, size_t *offset)
{
    int64_t at, last;
    if ((uint64_t)rva + n > UINT64_C(0x100000000)) return 0;
    at = xx_pe_inspect_rva_to_offset(&v->pe, rva);
    if (at < 0 || !extent(size, (uint64_t)at, n)) return 0;
    if (n) {
        last = xx_pe_inspect_rva_to_offset(&v->pe, rva + n - 1);
        if (last < at || (uint64_t)(last - at) != n - 1) return 0;
    }
    *offset = (size_t)at;
    return 1;
}
JSVal xxdebugscript_manifest_resources(JSCtx *c, const uint8_t *data, size_t size)
{
    xx_dotnet_inspection v = {0};
    xx_io_device *device = NULL;
    xx_pd_struct pd = xx_pd_init();
    JSVal list = js_new_array(c);
    const char *error = "invalid managed resource metadata";
    uint32_t i, total, rva, region_size;
    size_t region = 0;
    if (!inspect(data, size, &device, &v, &pd) || v.cli.nCliOffset < 0 || !extent(size, (uint64_t)v.cli.nCliOffset, 32)) goto bad;
    total = v.cli.pRows[40];
    if (total > RESOURCE_LIMIT) goto bad;
    rva = r32(data + v.cli.nCliOffset + 24);
    region_size = r32(data + v.cli.nCliOffset + 28);
    if (region_size && !mapped(&v, size, rva, region_size, &region)) goto bad;
    for (i = 1; i <= total; ++i) {
        int64_t row;
        uint32_t width, relative, implementation, length = 0;
        size_t at = 0, name_size;
        const uint8_t *p;
        const char *name;
        JSVal obj;
        if (!xx_dotnet_inspect_table_row(&v, 40, i, &row, &width) || row < 0 || !extent(size, row, width) ||
            width != 8u + (unsigned)v.cli.nStringIndexSize + (unsigned)v.cli.nImplementationSize)
            goto bad;
        p = data + row;
        relative = r32(p);
        if (!heap_text(data, size, &v, idx(p + 8, v.cli.nStringIndexSize), &name, &name_size)) goto bad;
        implementation = idx(p + 8 + v.cli.nStringIndexSize, v.cli.nImplementationSize);
        if (!implementation) {
            if (!region_size || relative > region_size || region_size - relative < 4) goto bad;
            at = region + relative;
            length = r32(data + at);
            if (length > region_size - relative - 4) goto bad;
            at += 4;
        }
        obj = js_new_object(c);
        number(c, obj, "rid", i);
        number(c, obj, "flags", r32(p + 4));
        number(c, obj, "implementation", implementation);
        number(c, obj, "offset", at);
        number(c, obj, "size", length);
        js_set(c, obj, "name", js_strn(c, name, name_size));
        js_array_push(c, list, obj);
    }
    xx_dotnet_inspect_free(&v);
    if (device) xx_io_close(device);
    return list;
bad:
    js_release(c, list);
    xx_dotnet_inspect_free(&v);
    if (device) xx_io_close(device);
    return js_throw(c, "DotNet resources: %s", error);
}
JSVal xxdebugscript_net_type_present(JSCtx *c, const uint8_t *data, size_t size, const char *ns, const char *name)
{
    xx_dotnet_inspection v = {0};
    xx_io_device *device = NULL;
    xx_pd_struct pd = xx_pd_init();
    int present;
    if (!inspect(data, size, &device, &v, &pd)) {
        xx_dotnet_inspect_free(&v);
        if (device) xx_io_close(device);
        return js_throw(c, "DotNet: invalid managed type metadata");
    }
    present = xx_dotnet_inspect_net_type_present(&v, ns, name);
    xx_dotnet_inspect_free(&v);
    if (device) xx_io_close(device);
    return js_bool(present);
}
JSVal xxdebugscript_assembly_info(JSCtx *c, const uint8_t *data, size_t size)
{
    xx_dotnet_inspection v = {0};
    xx_io_device *device = NULL;
    xx_pd_struct pd = xx_pd_init();
    JSVal obj = js_new_object(c);
    int64_t row;
    uint32_t width;
    const uint8_t *p;
    const char *name, *culture;
    size_t n, k;
    char version[64];
    if (!inspect(data, size, &device, &v, &pd) || v.cli.pRows[32] != 1 || !xx_dotnet_inspect_table_row(&v, 32, 1, &row, &width) || row < 0 || !extent(size, row, width) ||
        width != 16u + (unsigned)v.cli.nBlobIndexSize + 2u * (unsigned)v.cli.nStringIndexSize)
        goto bad;
    p = data + row;
    if (!heap_text(data, size, &v, idx(p + 16 + v.cli.nBlobIndexSize, v.cli.nStringIndexSize), &name, &n) || !n ||
        !heap_text(data, size, &v, idx(p + 16 + v.cli.nBlobIndexSize + v.cli.nStringIndexSize, v.cli.nStringIndexSize), &culture, &k))
        goto bad;
    snprintf(version, sizeof(version), "%u.%u.%u.%u", idx(p + 4, 2), idx(p + 6, 2), idx(p + 8, 2), idx(p + 10, 2));
    js_set(c, obj, "name", js_strn(c, name, n));
    js_set(c, obj, "culture", js_strn(c, culture, k));
    js_set(c, obj, "version", js_str(c, version));
    number(c, obj, "entryToken", v.cli.nEntryPointToken);
    number(c, obj, "flags", v.cli.nFlags);
    xx_dotnet_inspect_free(&v);
    if (device) xx_io_close(device);
    return obj;
bad:
    js_release(c, obj);
    xx_dotnet_inspect_free(&v);
    if (device) xx_io_close(device);
    return js_throw(c, "DotNet: invalid assembly identity");
}
static int seven(const uint8_t *data, size_t end, size_t *at, uint32_t *value)
{
    unsigned i;
    uint32_t n = 0;
    for (i = 0; i < 5; ++i) {
        uint8_t b;
        if (*at >= end) return 0;
        b = data[(*at)++];
        if (i == 4 && b > 15) return 0;
        n |= (uint32_t)(b & 0x7f) << (7 * i);
        if (!(b & 0x80)) {
            *value = n;
            return 1;
        }
    }
    return 0;
}
static JSVal utf16_name(JSCtx *c, const uint8_t *p, size_t size)
{
    char *text, *out;
    size_t at;
    JSVal result;
    if ((size & 1) || size > RESOURCE_LIMIT || !(text = malloc(size * 2 + 1))) return js_undefined();
    out = text;
    for (at = 0; at < size; at += 2) {
        uint32_t ch = idx(p + at, 2);
        if (!ch) goto bad;
        if (ch >= 0xd800 && ch <= 0xdbff) {
            uint32_t low;
            if (size - at < 4) goto bad;
            low = idx(p + at + 2, 2);
            if (low < 0xdc00 || low > 0xdfff) goto bad;
            ch = 0x10000 + ((ch - 0xd800) << 10) + low - 0xdc00;
            at += 2;
        } else if (ch >= 0xdc00 && ch <= 0xdfff) goto bad;
        if (ch < 0x80) *out++ = (char)ch;
        else if (ch < 0x800) {
            *out++ = (char)(0xc0 | ch >> 6);
            *out++ = (char)(0x80 | (ch & 63));
        } else if (ch < 0x10000) {
            *out++ = (char)(0xe0 | ch >> 12);
            *out++ = (char)(0x80 | ((ch >> 6) & 63));
            *out++ = (char)(0x80 | (ch & 63));
        } else {
            *out++ = (char)(0xf0 | ch >> 18);
            *out++ = (char)(0x80 | ((ch >> 12) & 63));
            *out++ = (char)(0x80 | ((ch >> 6) & 63));
            *out++ = (char)(0x80 | (ch & 63));
        }
    }
    result = js_strn(c, text, (size_t)(out - text));
    free(text);
    return result;
bad:
    free(text);
    return js_undefined();
}
JSVal xxdebugscript_resource_entries(JSCtx *c, const uint8_t *data, size_t size)
{
    JSVal list = js_new_array(c);
    size_t at, hashes, positions, names, data_start;
    uint32_t count, types, i;
    if (!data || size > IMAGE_LIMIT || size < 12 || r32(data) != UINT32_C(0xbeefcace) || r32(data + 4) != 1) goto bad;
    at = 12;
    if (!extent(size, at, r32(data + 8))) goto bad;
    at += r32(data + 8);
    if (!extent(size, at, 12) || r32(data + at) != 2) goto bad;
    count = r32(data + at + 4);
    types = r32(data + at + 8);
    at += 12;
    if (count > RESOURCE_LIMIT || types > RESOURCE_LIMIT) goto bad;
    for (i = 0; i < types; ++i) {
        uint32_t length;
        if (!seven(data, size, &at, &length) || length > RESOURCE_LIMIT || !extent(size, at, length)) goto bad;
        at += length;
    }
    at = (at + 7) & ~(size_t)7;
    hashes = at;
    if (!extent(size, at, (uint64_t)count * 8 + 4)) goto bad;
    positions = hashes + (size_t)count * 4;
    at += (size_t)count * 8;
    data_start = r32(data + at);
    names = at + 4;
    if (data_start < names || data_start > size) goto bad;
    for (i = 0; i < count; ++i) {
        uint32_t name_size, offset, type, length;
        size_t name_at, payload;
        JSVal name, obj;
        offset = r32(data + positions + (size_t)i * 4);
        if (offset > data_start - names) goto bad;
        name_at = names + offset;
        if (!seven(data, data_start, &name_at, &name_size) || !extent(data_start, name_at, (uint64_t)name_size + 4)) goto bad;
        name = utf16_name(c, data + name_at, name_size);
        if (js_is_undefined(name)) goto bad;
        offset = r32(data + name_at + name_size);
        if (offset > size - data_start) {
            js_release(c, name);
            goto bad;
        }
        payload = data_start + offset;
        if (!seven(data, size, &payload, &type) || (type != 32 && type != 33) || !extent(size, payload, 4)) {
            js_release(c, name);
            goto bad;
        }
        length = r32(data + payload);
        payload += 4;
        if (!extent(size, payload, length)) {
            js_release(c, name);
            goto bad;
        }
        obj = js_new_object(c);
        js_set(c, obj, "name", name);
        number(c, obj, "type", type);
        number(c, obj, "offset", payload);
        number(c, obj, "size", length);
        js_array_push(c, list, obj);
    }
    return list;
bad:
    js_release(c, list);
    return js_throw(c, "DotNet: malformed or unsupported .resources v2 byte-array container");
}
static int plain_output_root(const char *root)
{
#ifdef _WIN32
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root, -1, NULL, 0);
    wchar_t *wide;
    DWORD attributes, error;
    if (n <= 0 || !(wide = malloc((size_t)n * sizeof(*wide)))) return 0;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root, -1, wide, n)) {
        free(wide);
        return 0;
    }
    attributes = GetFileAttributesW(wide);
    error = GetLastError();
    free(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES) return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
#else
    struct stat st;
    if (lstat(root, &st)) return errno == ENOENT;
    return S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode);
#endif
}
int xxdebugscript_save_relative(const uint8_t *data, size_t size, const char *root, const char *relative)
{
    xx_io_extract_scope scope = {0};
    xx_io_device *file = NULL;
    size_t n, k, start;
    char *path;
    int okay = 0;
    char *root_copy;
    size_t root_size;
    if (!root || !*root || !relative || !*relative || (n = strlen(relative)) > 0x1000 || strlen(root) > 0x4000) return 0;
    /* Portable relative paths: reject traversal, ADS/drives, reserved Windows
     * characters and names that Windows would silently normalize. */
    for (start = 0, k = 0; k <= n; ++k) {
        unsigned char ch = (unsigned char)relative[k];
        if (ch == '/' || !ch) {
            size_t length = k - start;
            char base[5];
            size_t j = 0;
            if (!length || (length == 1 && relative[start] == '.') || (length == 2 && relative[start] == '.' && relative[start + 1] == '.') || relative[k - 1] == '.' ||
                relative[k - 1] == ' ')
                return 0;
            while (j < length && j < 4 && relative[start + j] != '.') {
                base[j] = (char)toupper((unsigned char)relative[start + j]);
                ++j;
            }
            base[j] = 0;
            if ((j == length || relative[start + j] == '.') && (!strcmp(base, "CON") || !strcmp(base, "PRN") || !strcmp(base, "AUX") || !strcmp(base, "NUL") ||
                                                                (j == 4 && (!memcmp(base, "COM", 3) || !memcmp(base, "LPT", 3)) && base[3] >= '1' && base[3] <= '9')))
                return 0;
            start = k + 1;
        } else if (ch < 32 || strchr("\\:*?\"<>|", ch)) return 0;
    }
    root_size = strlen(root);
    root_copy = malloc(root_size + 1);
    if (!root_copy) return 0;
    memcpy(root_copy, root, root_size + 1);
    while (root_size > 1 && (root_copy[root_size - 1] == '/' || root_copy[root_size - 1] == '\\')) {
        if (root_size == 3 && root_copy[1] == ':') break;
        root_copy[--root_size] = 0;
    }
    root = root_copy;
    if (!plain_output_root(root)) {
        free(root_copy);
        return 0;
    }
    path = malloc(strlen(root) + n + 2);
    if (!path) {
        free(root_copy);
        return 0;
    }
    strcpy(path, root);
    strcat(path, "/");
    strcat(path, relative);
    if (!xx_io_extract_begin(&scope, root)) goto done;
    if (!xx_io_create_dirs_a(path, false)) goto end;
    file = xx_io_file_open(path, "wbx");
    if (file) {
        okay = xx_io_write(file, data, size) == (ssize_t)size;
        if (xx_io_close(file)) okay = 0;
        file = NULL;
        if (!okay) xx_io_file_remove_a(path);
    }
end:
    xx_io_extract_end(&scope);
done:
    free(path);
    free(root_copy);
    return okay;
}
