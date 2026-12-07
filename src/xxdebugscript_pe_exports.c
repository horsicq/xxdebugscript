/* Copyright (c) 2026 hors<horsicq@gmail.com> */

#include "xxdebugscript_pe_exports.h"

#include <string.h>

#define PE_MAX_MODULES 0x100u
#define PE_MAX_EXPORTS 0x10000u
#define PE_MAX_NAME 0x200u
#define PE_READ_BUDGET 0x200000u
#define PE_FORWARD_DEPTH 8u

typedef struct pe_reader {
    xxdebugscript_pe_reader read;
    void *context;
    uint64_t maximum;
    size_t budget;
    unsigned width;
} pe_reader;

typedef struct pe_module {
    uint64_t base;
    uint32_t size;
} pe_module;

static uint32_t little32(const uint8_t *b)
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8u) | ((uint32_t)b[2] << 16u) | ((uint32_t)b[3] << 24u);
}
static unsigned fold(unsigned c)
{
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}
static int dll_suffix(const char *name, size_t length)
{
    return length >= 4u && name[length - 4u] == '.' && fold((unsigned char)name[length - 3u]) == 'd' && fold((unsigned char)name[length - 2u]) == 'l' &&
           fold((unsigned char)name[length - 1u]) == 'l';
}
static int module_equal(const char *a, const char *b)
{
    size_t i, x = strlen(a), y = strlen(b);
    if (dll_suffix(a, x)) x -= 4u;
    if (dll_suffix(b, y)) y -= 4u;
    if (x != y) return 0;
    for (i = 0u; i < x; ++i)
        if (fold((unsigned char)a[i]) != fold((unsigned char)b[i])) return 0;
    return 1;
}
static int valid_name(const char *name, size_t maximum, int module)
{
    size_t i;
    if (!name || !name[0]) return 0;
    for (i = 0u; i <= maximum; ++i) {
        unsigned c = (unsigned char)name[i];
        if (!c) return i != 0u;
        if (c < 0x20u || c > 0x7eu || c == '!' || (module && (c == '/' || c == '\\' || c == ':'))) return 0;
    }
    return 0;
}
static xxdebugscript_status read_exact(pe_reader *reader, uint64_t at, void *out, size_t size)
{
    size_t read = 0u;
    xxdebugscript_status status;
    if (at > reader->maximum || (size && size - 1u > reader->maximum - at)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    if (size > reader->budget) return XXDEBUGSCRIPT_E_NO_RESOURCES;
    reader->budget -= size;
    status = reader->read(reader->context, at, out, size, &read);
    if (status != XXDEBUGSCRIPT_OK || read != size) return XXDEBUGSCRIPT_E_ACCESS;
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status pointer(pe_reader *reader, uint64_t at, uint64_t *out)
{
    uint8_t bytes[8];
    unsigned i;
    xxdebugscript_status status = read_exact(reader, at, bytes, reader->width);
    *out = 0u;
    if (status != XXDEBUGSCRIPT_OK) return status;
    for (i = 0u; i < reader->width; ++i) *out |= (uint64_t)bytes[i] << (8u * i);
    return XXDEBUGSCRIPT_OK;
}
static xxdebugscript_status field_pointer(pe_reader *reader, uint64_t at, unsigned offset, uint64_t *out)
{
    if (at > reader->maximum - offset) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    return pointer(reader, at + offset, out);
}
static xxdebugscript_status rva_read(pe_reader *reader, const pe_module *module, uint32_t rva, void *out, size_t size)
{
    if (rva > module->size || size > module->size - rva || module->base > reader->maximum - rva) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    return read_exact(reader, module->base + rva, out, size);
}
static xxdebugscript_status find_module(pe_reader *reader, uint64_t teb, const char *name, pe_module *module)
{
    uint64_t peb, ldr, head, node, visited[PE_MAX_MODULES];
    unsigned count, i;
    xxdebugscript_status status;
    status = field_pointer(reader, teb, reader->width == 8u ? 0x60u : 0x30u, &peb);
    if (status != XXDEBUGSCRIPT_OK) return status;
    if (!peb) return XXDEBUGSCRIPT_E_NOT_FOUND;
    status = field_pointer(reader, peb, reader->width == 8u ? 0x18u : 0x0cu, &ldr);
    if (status != XXDEBUGSCRIPT_OK) return status;
    if (!ldr) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (ldr > reader->maximum - (reader->width == 8u ? 0x10u : 0x0cu)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    head = ldr + (reader->width == 8u ? 0x10u : 0x0cu);
    status = pointer(reader, head, &node);
    if (status != XXDEBUGSCRIPT_OK) return status;
    for (count = 0u; node != head && count < PE_MAX_MODULES; ++count) {
        uint8_t descriptor[16], size_bytes[4], wide_name[PE_MAX_NAME];
        uint64_t text = 0u;
        unsigned length, pointer_at = reader->width == 8u ? 8u : 4u;
        char basename[PE_MAX_NAME / 2u + 1u];
        for (i = 0u; i < count; ++i)
            if (visited[i] == node) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        visited[count] = node;
        if (node > reader->maximum - 0x68u) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        status = read_exact(reader, node + (reader->width == 8u ? 0x58u : 0x2cu), descriptor, reader->width == 8u ? 16u : 8u);
        if (status != XXDEBUGSCRIPT_OK) return status;
        length = descriptor[0] | ((unsigned)descriptor[1] << 8u);
        if ((length & 1u) || length > sizeof(wide_name)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        for (i = 0u; i < reader->width; ++i) text |= (uint64_t)descriptor[pointer_at + i] << (8u * i);
        status = read_exact(reader, text, wide_name, length);
        if (status != XXDEBUGSCRIPT_OK) return status;
        for (i = 0u; i < length / 2u; ++i) {
            if (wide_name[2u * i + 1u] || !wide_name[2u * i]) break;
            basename[i] = (char)wide_name[2u * i];
        }
        basename[i] = 0;
        if (i == length / 2u && module_equal(basename, name)) {
            status = field_pointer(reader, node, reader->width == 8u ? 0x30u : 0x18u, &module->base);
            if (status != XXDEBUGSCRIPT_OK) return status;
            status = read_exact(reader, node + (reader->width == 8u ? 0x40u : 0x20u), size_bytes, 4u);
            if (status != XXDEBUGSCRIPT_OK) return status;
            module->size = little32(size_bytes);
            if (!module->base || module->size < 0x1000u || module->size > 0x80000000u || module->size - 1u > reader->maximum - module->base)
                return XXDEBUGSCRIPT_E_BAD_IMAGE;
            return XXDEBUGSCRIPT_OK;
        }
        status = pointer(reader, node, &node);
        if (status != XXDEBUGSCRIPT_OK) return status;
    }
    return node == head ? XXDEBUGSCRIPT_E_NOT_FOUND : XXDEBUGSCRIPT_E_NO_RESOURCES;
}

static xxdebugscript_status resolve(pe_reader *reader, uint64_t teb, const char *module_name, const char *name, uint64_t *address, unsigned depth)
{
    pe_module module;
    uint8_t bytes[128], directory[40];
    uint32_t nt, image_size, exports, export_size, functions, names, ordinals, count, named, ordinal_base, function_rva;
    uint32_t ordinal = UINT32_MAX, i;
    unsigned optional_size, magic, directory_at;
    xxdebugscript_status status;
    if (depth >= PE_FORWARD_DEPTH) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    status = find_module(reader, teb, module_name, &module);
    if (status != XXDEBUGSCRIPT_OK) return status;
    status = rva_read(reader, &module, 0u, bytes, 64u);
    if (status != XXDEBUGSCRIPT_OK) return status;
    if (bytes[0] != 'M' || bytes[1] != 'Z') return XXDEBUGSCRIPT_E_BAD_IMAGE;
    nt = little32(bytes + 0x3cu);
    status = rva_read(reader, &module, nt, bytes, 24u);
    if (status != XXDEBUGSCRIPT_OK) return status;
    if (memcmp(bytes, "PE\0\0", 4u)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    optional_size = bytes[20] | ((unsigned)bytes[21] << 8u);
    directory_at = reader->width == 8u ? 112u : 96u;
    if (optional_size < directory_at + 8u || nt > UINT32_MAX - 24u || nt + 24u > module.size || optional_size > module.size - (nt + 24u))
        return XXDEBUGSCRIPT_E_BAD_IMAGE;
    status = rva_read(reader, &module, nt + 24u, bytes, directory_at + 8u);
    if (status != XXDEBUGSCRIPT_OK) return status;
    magic = bytes[0] | ((unsigned)bytes[1] << 8u);
    if (magic != (reader->width == 8u ? 0x20bu : 0x10bu)) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    image_size = little32(bytes + 56u);
    if (image_size < 0x1000u || image_size > module.size) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    module.size = image_size;
    if (!little32(bytes + directory_at - 4u)) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (little32(bytes + directory_at - 4u) > (optional_size - directory_at) / 8u) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    exports = little32(bytes + directory_at);
    export_size = little32(bytes + directory_at + 4u);
    if (!exports && !export_size) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (!exports || export_size < sizeof(directory) || exports > module.size || export_size > module.size - exports) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    status = rva_read(reader, &module, exports, directory, sizeof(directory));
    if (status != XXDEBUGSCRIPT_OK) return status;
    ordinal_base = little32(directory + 16u);
    count = little32(directory + 20u);
    named = little32(directory + 24u);
    functions = little32(directory + 28u);
    names = little32(directory + 32u);
    ordinals = little32(directory + 36u);
    if (!count) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (count > PE_MAX_EXPORTS || named > PE_MAX_EXPORTS || !functions || (named && (!names || !ordinals)) || functions > module.size ||
        count > (module.size - functions) / 4u || names > module.size || named > (module.size - names) / 4u || ordinals > module.size ||
        named > (module.size - ordinals) / 2u)
        return XXDEBUGSCRIPT_E_BAD_IMAGE;
    if (name[0] == '#') {
        uint64_t number = 0u;
        for (i = 1u; name[i]; ++i) {
            if (name[i] < '0' || name[i] > '9' || number > UINT32_MAX / 10u) return XXDEBUGSCRIPT_E_BAD_IMAGE;
            number = number * 10u + (unsigned)(name[i] - '0');
            if (number > UINT32_MAX) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        }
        if (i == 1u || number < ordinal_base || number - ordinal_base >= count) return XXDEBUGSCRIPT_E_NOT_FOUND;
        ordinal = (uint32_t)(number - ordinal_base);
    } else
        for (i = 0u; i < named; ++i) {
            uint32_t name_rva;
            size_t j;
            status = rva_read(reader, &module, names + i * 4u, bytes, 4u);
            if (status != XXDEBUGSCRIPT_OK) return status;
            name_rva = little32(bytes);
            for (j = 0u; j <= PE_MAX_NAME; ++j) {
                if (name_rva > UINT32_MAX - j) return XXDEBUGSCRIPT_E_BAD_IMAGE;
                status = rva_read(reader, &module, name_rva + (uint32_t)j, bytes, 1u);
                if (status != XXDEBUGSCRIPT_OK) return status;
                if (bytes[0] != (unsigned char)name[j]) break;
                if (!bytes[0]) {
                    status = rva_read(reader, &module, ordinals + i * 2u, bytes, 2u);
                    if (status != XXDEBUGSCRIPT_OK) return status;
                    ordinal = bytes[0] | ((uint32_t)bytes[1] << 8u);
                    break;
                }
            }
            if (ordinal != UINT32_MAX) break;
        }
    if (ordinal == UINT32_MAX) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (ordinal >= count) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    status = rva_read(reader, &module, functions + ordinal * 4u, bytes, 4u);
    if (status != XXDEBUGSCRIPT_OK) return status;
    function_rva = little32(bytes);
    if (!function_rva) return XXDEBUGSCRIPT_E_NOT_FOUND;
    if (function_rva >= exports && function_rva - exports < export_size) {
        char forward[PE_MAX_NAME + 1u], target_module[PE_MAX_NAME + 1u], *separator;
        unsigned j;
        for (j = 0u; j < PE_MAX_NAME; ++j) {
            if (j >= export_size - (function_rva - exports)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
            status = rva_read(reader, &module, function_rva + j, bytes, 1u);
            if (status != XXDEBUGSCRIPT_OK) return status;
            forward[j] = (char)bytes[0];
            if (!bytes[0]) break;
        }
        if (j == PE_MAX_NAME) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        separator = strrchr(forward, '.');
        if (!separator || separator == forward || !separator[1]) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        *separator = 0;
        memcpy(target_module, forward, (size_t)(separator - forward) + 1u);
        if (!valid_name(target_module, PE_MAX_NAME / 2u, 1) || !valid_name(separator + 1u, PE_MAX_NAME, 0)) return XXDEBUGSCRIPT_E_BAD_IMAGE;
        return resolve(reader, teb, target_module, separator + 1u, address, depth + 1u);
    }
    if (function_rva >= module.size || module.base > reader->maximum - function_rva) return XXDEBUGSCRIPT_E_BAD_IMAGE;
    *address = module.base + function_rva;
    return XXDEBUGSCRIPT_OK;
}

xxdebugscript_status xxdebugscript_pe_resolve(xxdebugscript_pe_reader read, void *context, uint64_t teb, unsigned width, const char *module, const char *name,
                                              uint64_t *address)
{
    pe_reader reader;
    if (address) *address = 0u;
    if (!read || !address || !valid_name(module, PE_MAX_NAME / 2u, 1) || !valid_name(name, PE_MAX_NAME, 0)) return XXDEBUGSCRIPT_E_INVALID_ARGUMENT;
    if ((width != 4u && width != 8u) || !teb) return XXDEBUGSCRIPT_E_UNSUPPORTED;
    reader.read = read;
    reader.context = context;
    reader.width = width;
    reader.maximum = width == 8u ? UINT64_MAX : UINT32_MAX;
    reader.budget = PE_READ_BUDGET;
    return resolve(&reader, teb, module, name, address, 0u);
}
