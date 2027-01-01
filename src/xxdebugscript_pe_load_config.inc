/* Bounded IMAGE_LOAD_CONFIG_DIRECTORY validation for the common PE rebuilder.
 * Existing section RVAs are retained; image-base-sized fields are changed only
 * after every referenced object has a unique owner in the final image. */

#define REB_LC_CF_TABLE_PRESENT 0x00000400u
#define REB_LC_LONGJUMP_TABLE_PRESENT 0x00010000u
#define REB_LC_EH_TABLE_PRESENT 0x00400000u
#define REB_LC_KNOWN_FLAGS 0x03ffff00u
#define REB_LC_STRIDE_MASK 0xf0000000u
#define REB_LC_TABLE_LIMIT 1048576u

static uint64_t reb_lc_field(const uint8_t *config, uint32_t size, uint32_t offset, unsigned width)
{
    if (offset > size || width > size - offset) return 0;
    return width == 8u ? rd64(config + offset) : width == 2u ? rd16(config + offset) : rd32(config + offset);
}

static void reb_lc_put(uint8_t *config, unsigned width, uint64_t value)
{
    put32(config, (uint32_t)value);
    if (width == 8u) put32(config + 4u, (uint32_t)(value >> 32));
}

/* Exactly one final section must own the whole range. In particular, a table
 * that merely starts in a section or crosses into a second mapping is not a
 * serializable security table. Code targets additionally require MEM_EXECUTE. */
static int reb_lc_section(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count, uint32_t rva, uint64_t size, int code)
{
    uint32_t i, owners = 0;
    if (!size || rva > image_size || size > image_size - rva || size > UINT32_MAX) return 0;
    for (i = 0; i < section_count; ++i) {
        const uint8_t *row = img + sections + (size_t)i * 40u;
        uint32_t va = rd32(row + 12u), extent = rd32(row + 8u), delta;
        if (rva < va) continue;
        delta = rva - va;
        if (delta > extent || size > (uint64_t)extent - delta) continue;
        if (code && !(rd32(row + 36u) & 0x20000000u)) return 0;
        ++owners;
    }
    return owners == 1u;
}

static int reb_lc_pointer(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count, uint64_t old_base, uint64_t value, int code,
                          uint32_t *rva)
{
    uint64_t relative;
    if (!value) return 1;
    if (value < old_base) return 0;
    relative = value - old_base;
    if (relative > UINT32_MAX || !reb_lc_section(img, image_size, sections, section_count, (uint32_t)relative, 1u, code)) return 0;
    if (rva) *rva = (uint32_t)relative;
    return 1;
}

/* CFG, address-taken-IAT, long-jump, safe-SEH and EH-continuation records all
 * start with a target RVA. Windows consumes these as ordered target sets. */
static int reb_lc_targets(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count, uint32_t table, uint64_t count, uint32_t stride)
{
    uint64_t i, bytes;
    uint32_t previous = 0;
    if (!table || !count || count > REB_LC_TABLE_LIMIT || stride < 4u || stride > 19u || count > UINT64_MAX / stride) return 0;
    bytes = count * stride;
    if (!reb_lc_section(img, image_size, sections, section_count, table, bytes, 0)) {
        if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
            fprintf(stderr, "[xxdebugscript] invalid Guard table storage: table=%x count=%llu stride=%u image=%llx\n", table,
                    (unsigned long long)count, stride, (unsigned long long)image_size);
        return 0;
    }
    for (i = 0; i < count; ++i) {
        uint32_t target = rd32(img + table + (size_t)i * stride);
        if (!target || (i && target <= previous) || !reb_lc_section(img, image_size, sections, section_count, target, 1u, 1)) {
            if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL)
                fprintf(stderr, "[xxdebugscript] invalid Guard target: table=%x index=%llu target=%x previous=%x\n", table,
                        (unsigned long long)i, target, previous);
            return 0;
        }
        previous = target;
    }
    return 1;
}

static int reb_lc_dynamic(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count, uint32_t table, uint32_t section_number,
                          uint32_t section_offset, int chpe)
{
    uint64_t payload, total, at;
    uint32_t version;
    if (!table || !section_number || section_number > section_count ||
        !reb_lc_section(img, image_size, sections, section_count, table, 8u, 0))
        return 0;
    version = rd32(img + table);
    payload = rd32(img + table + 4u);
    if ((version != 1u && version != 2u) || payload > image_size || payload > UINT64_MAX - 8u || (chpe && !payload)) return 0;
    total = payload + 8u;
    if (!reb_lc_section(img, image_size, sections, section_count, table, total, 0)) return 0;
    {
        const uint8_t *row = img + sections + (size_t)(section_number - 1u) * 40u;
        uint32_t va = rd32(row + 12u);
        if (table < va || table - va != section_offset) return 0;
    }
    for (at = 8u; at < total;) {
        uint64_t relocations, record_size, block = 0u;
        if (total - at < 12u) return 0;
        relocations = rd32(img + table + (size_t)at + 8u);
        if (relocations < 8u || (relocations & 3u) || relocations > total - at - 12u) return 0;
        record_size = relocations + 12u;
        while (block < relocations) {
            uint64_t block_size, position;
            uint32_t page;
            const uint8_t *base = img + table + (size_t)at + 12u + (size_t)block;
            if (relocations - block < 8u) return 0;
            page = rd32(base);
            block_size = rd32(base + 4u);
            if (block_size < 8u || (block_size & 3u) || block_size > relocations - block) return 0;
            for (position = 8u; position < block_size; position += 2u) {
                uint16_t entry = (uint16_t)(base[position] | ((uint16_t)base[position + 1u] << 8));
                unsigned type = entry >> 12, width = type == 1u || type == 2u ? 2u : type == 3u ? 4u : type == 10u ? 8u : 0u;
                uint64_t target;
                if (!type) continue;
                /* HIGHADJ carries a second, semantic entry. It is not retained
                 * as an opaque dynamic relocation because the common rebuilder
                 * cannot prove its addend transformation. */
                if (!width) return 0;
                target = (uint64_t)page + (entry & 0xfffu);
                if (target > UINT32_MAX || !reb_lc_section(img, image_size, sections, section_count, (uint32_t)target, width, 0)) return 0;
            }
            block += block_size;
        }
        at += record_size;
    }
    return at == total;
}

static int reb_pe_load_config(xxdebug_script *s, uint8_t *img, size_t image_size, uint32_t nt, uint32_t opt, uint32_t dirbase, uint32_t nsec,
                              uint64_t old_base, uint64_t new_base)
{
    static const uint16_t pointers32[] = {32u, 56u, 60u, 64u, 72u, 76u, 80u, 104u, 112u, 120u, 124u,
                                          128u, 132u, 144u, 156u, 160u, 164u, 172u, 176u, 180u, 184u, 188u, 192u};
    static const uint16_t pointers64[] = {40u, 80u, 88u, 96u, 112u, 120u, 128u, 160u, 176u, 192u, 200u,
                                          208u, 216u, 232u, 248u, 256u, 264u, 280u, 288u, 296u, 304u, 312u, 320u};
    const uint16_t *pointers;
    const char *error = "invalid directory";
    uint32_t directory_rva = rd32(img + dirbase + 80u), directory_size = rd32(img + dirbase + 84u);
    uint32_t sections = opt + rd16(img + nt + 20u), size, flags, stride;
    uint32_t cf = 0, iat = 0, longjump = 0, dynamic = 0, chpe = 0, seh = 0, eh = 0;
    uint64_t cf_count, iat_count, longjump_count, seh_count, eh_count;
    unsigned width, count_width, i, pointer_count;
    uint8_t *config;
    int is64;

    if (!directory_rva && !directory_size) return 1;
    if (!directory_rva || directory_size < 4u || !reb_lc_section(img, image_size, sections, nsec, directory_rva, 4u, 0)) goto invalid;
    config = img + directory_rva;
    size = rd32(config);
    /* Old linkers can leave Size zero and use the directory extent instead. */
    if (!size) size = directory_size;
    is64 = rd16(img + opt) == 0x20bu;
    width = is64 ? 8u : 4u;
    count_width = width;
    /* MSVC x86 SafeSEH outputs can declare a small DataDirectory size (64)
     * while the structure's own Size covers later fields (192). The structure
     * Size is authoritative: it is capped by the architecture maximum here and
     * checked against one final section below, and reb_lc_field bounds reads. */
    if (size < 4u || size > (is64 ? 328u : 196u)) {
        error = "unsupported architecture-specific size";
        goto invalid;
    }
    if (!reb_lc_section(img, image_size, sections, nsec, directory_rva, size, 0)) {
        error = "declared structure leaves its final section";
        goto invalid;
    }
    pointers = is64 ? pointers64 : pointers32;
    pointer_count = is64 ? (unsigned)(sizeof(pointers64) / sizeof(pointers64[0])) : (unsigned)(sizeof(pointers32) / sizeof(pointers32[0]));
    for (i = 0; i < pointer_count; ++i) {
        uint32_t offset = pointers[i];
        uint64_t value = reb_lc_field(config, size, offset, width);
        /* Only GuardRFFailureRoutine is a direct code VA. Fields such as
         * CastGuardOsDeterminedFailureMode and GuardCFCheckFunctionPointer
         * hold addresses of function-pointer variables in data sections. */
        int code = offset == (is64 ? 208u : 128u);
        if (!reb_lc_pointer(img, image_size, sections, nsec, old_base, value, code, NULL)) {
            error = "pointer-sized field is outside the final image or has invalid section permissions";
            goto invalid;
        }
    }

#define REB_LC_READ_RVA(destination, offset)                                      \
    do {                                                                          \
        uint64_t address = reb_lc_field(config, size, (offset), width);            \
        destination = 0;                                                          \
        if (address && !reb_lc_pointer(img, image_size, sections, nsec, old_base, address, 0, &destination)) goto invalid; \
    } while (0)
    REB_LC_READ_RVA(seh, is64 ? 96u : 64u);
    seh_count = reb_lc_field(config, size, is64 ? 104u : 68u, count_width);
    REB_LC_READ_RVA(cf, is64 ? 128u : 80u);
    cf_count = reb_lc_field(config, size, is64 ? 136u : 84u, count_width);
    flags = (uint32_t)reb_lc_field(config, size, is64 ? 144u : 88u, 4u);
    REB_LC_READ_RVA(iat, is64 ? 160u : 104u);
    iat_count = reb_lc_field(config, size, is64 ? 168u : 108u, count_width);
    REB_LC_READ_RVA(longjump, is64 ? 176u : 112u);
    longjump_count = reb_lc_field(config, size, is64 ? 184u : 116u, count_width);
    REB_LC_READ_RVA(dynamic, is64 ? 192u : 120u);
    REB_LC_READ_RVA(chpe, is64 ? 200u : 124u);
    REB_LC_READ_RVA(eh, is64 ? 264u : 164u);
    eh_count = reb_lc_field(config, size, is64 ? 272u : 168u, count_width);
#undef REB_LC_READ_RVA
    if (flags & ~(REB_LC_KNOWN_FLAGS | REB_LC_STRIDE_MASK)) {
        error = "unknown GuardFlags bits";
        goto invalid;
    }
    stride = 4u + (flags >> 28);
    if ((flags & REB_LC_STRIDE_MASK) && !(flags & REB_LC_CF_TABLE_PRESENT)) {
        error = "Guard table stride without a table";
        goto invalid;
    }
    if (!!seh != !!seh_count || !!cf != !!cf_count || !!iat != !!iat_count || !!longjump != !!longjump_count || !!eh != !!eh_count ||
        ((flags & REB_LC_CF_TABLE_PRESENT) && (!cf || !cf_count)) || (!(flags & REB_LC_CF_TABLE_PRESENT) && (cf || cf_count)) ||
        ((flags & REB_LC_LONGJUMP_TABLE_PRESENT) && (!longjump || !longjump_count)) || (!(flags & REB_LC_LONGJUMP_TABLE_PRESENT) && (longjump || longjump_count)) ||
        ((flags & REB_LC_EH_TABLE_PRESENT) && (!eh || !eh_count)) || (!(flags & REB_LC_EH_TABLE_PRESENT) && (eh || eh_count))) {
        error = "forged or incomplete Guard table declaration";
        goto invalid;
    }
    if ((seh && !reb_lc_targets(img, image_size, sections, nsec, seh, seh_count, 4u)) ||
        (cf && !reb_lc_targets(img, image_size, sections, nsec, cf, cf_count, stride)) ||
        (iat && !reb_lc_targets(img, image_size, sections, nsec, iat, iat_count, 4u)) ||
        (longjump && !reb_lc_targets(img, image_size, sections, nsec, longjump, longjump_count, 4u)) ||
        (eh && !reb_lc_targets(img, image_size, sections, nsec, eh, eh_count, 4u))) {
        error = "Guard targets are unordered, duplicated, non-executable or outside an emitted section";
        goto invalid;
    }
    if (dynamic || chpe) {
        uint32_t offset_field = is64 ? 224u : 136u, section_field = is64 ? 228u : 140u;
        uint32_t dynamic_offset, dynamic_section;
        if (size < section_field + 2u) {
            error = "dynamic relocation table lacks its section locator";
            goto invalid;
        }
        dynamic_offset = (uint32_t)reb_lc_field(config, size, offset_field, 4u);
        dynamic_section = (uint32_t)reb_lc_field(config, size, section_field, 2u);
        if (!reb_lc_dynamic(img, image_size, sections, nsec, dynamic, dynamic_section, dynamic_offset, chpe != 0u)) {
            error = "forged, incomplete or unsupported dynamic relocation table";
            goto invalid;
        }
    }

    /* Commit only after the complete policy succeeds. Table payloads are RVAs
     * and stay unchanged; every declared VA receives the same base delta. */
    for (i = 0; i < pointer_count; ++i) {
        uint32_t offset = pointers[i], rva;
        uint64_t value = reb_lc_field(config, size, offset, width);
        if (!value) continue;
        if (!reb_lc_pointer(img, image_size, sections, nsec, old_base, value, 0, &rva) || new_base > UINT64_MAX - rva) {
            error = "pointer cannot be represented at the declared image base";
            goto invalid;
        }
        reb_lc_put(config + offset, width, new_base + rva);
    }
    return 1;
invalid:
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) fprintf(stderr, "[xxdebugscript] PE load-config rejected: %s\n", error);
    js_throw(s->js, "PE load-config: %s", error);
    return 0;
}

#undef REB_LC_CF_TABLE_PRESENT
#undef REB_LC_LONGJUMP_TABLE_PRESENT
#undef REB_LC_EH_TABLE_PRESENT
#undef REB_LC_KNOWN_FLAGS
#undef REB_LC_STRIDE_MASK
#undef REB_LC_TABLE_LIMIT
