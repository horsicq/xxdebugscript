/* Bounded PE exception-directory validation for the common PE rebuilder.
 * The final layout keeps existing section RVAs, so valid RVA-based metadata is
 * preserved verbatim. Unsupported or incomplete runtime state fails the dump. */

#define REB_EXCEPTION_LIMIT 1048576u

static int reb_exception_unwind(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count,
                                uint32_t unwind, unsigned depth);

static int reb_exception_function(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count,
                                  const uint8_t *entry, uint32_t *begin_out, uint32_t *end_out, unsigned depth)
{
    uint32_t begin = rd32(entry), end = rd32(entry + 4u), unwind = rd32(entry + 8u);
    if (!begin || end <= begin || end - begin > image_size ||
        !reb_lc_section(img, image_size, sections, section_count, begin, end - begin, 1) ||
        !reb_lc_section(img, image_size, sections, section_count, unwind, 4u, 0))
        return 0;
    if (!reb_exception_unwind(img, image_size, sections, section_count, unwind, depth)) return 0;
    if (begin_out) *begin_out = begin;
    if (end_out) *end_out = end;
    return 1;
}

static int reb_exception_unwind(const uint8_t *img, size_t image_size, uint32_t sections, uint32_t section_count,
                                uint32_t unwind, unsigned depth)
{
    const uint8_t *info;
    uint32_t codes, record, required;
    unsigned version, flags;
    if (depth > 64u || !reb_lc_section(img, image_size, sections, section_count, unwind, 4u, 0)) return 0;
    info = img + unwind;
    version = info[0] & 7u;
    flags = info[0] >> 4;
    codes = info[2];
    /* Windows x64 Unwind V2 (MSVC /d2epilogunwind) keeps the v1 header, flag
     * and handler/chained-record layout; only epilog unwind codes differ. */
    if ((version != 1u && version != 2u) || (flags & ~7u) || ((flags & 4u) && (flags & 3u))) return 0;
    record = 4u + codes * 2u;
    record = (record + 3u) & ~3u;
    required = record + ((flags & 4u) ? 12u : (flags & 3u) ? 4u : 0u);
    if (!reb_lc_section(img, image_size, sections, section_count, unwind, required, 0)) return 0;
    if (flags & 4u)
        return reb_exception_function(img, image_size, sections, section_count, info + record, NULL, NULL, depth + 1u);
    if (flags & 3u) {
        uint32_t handler = rd32(info + record);
        if (!reb_lc_section(img, image_size, sections, section_count, handler, 1u, 1)) return 0;
    }
    return 1;
}

static int reb_pe_exception(xxdebug_script *s, const uint8_t *img, size_t image_size, uint32_t nt, uint32_t dirbase,
                            uint32_t nsec, uint32_t sections)
{
    uint32_t table = rd32(img + dirbase + 24u), size = rd32(img + dirbase + 28u);
    uint32_t count, i, previous_end = 0u;
    const char *error = "invalid directory";
    if (!table && !size) return 1;
    /* PE32 safe-exception-handler tables are covered by load-config validation.
     * A native x86 exception directory and non-AMD64 packed unwind formats are
     * not silently serialized with assumptions about their record layout. */
    if (rd16(img + nt + 4u) != 0x8664u) {
        error = "unsupported machine-specific exception directory";
        goto invalid;
    }
    if (!table || size < 12u || size % 12u || size / 12u > REB_EXCEPTION_LIMIT) {
        error = "unsupported or truncated runtime-function table";
        goto invalid;
    }
    count = size / 12u;
    if (!reb_lc_section(img, image_size, sections, nsec, table, size, 0)) {
        error = "runtime-function table leaves its final section";
        goto invalid;
    }
    for (i = 0; i < count; ++i) {
        uint32_t begin, end;
        if (!reb_exception_function(img, image_size, sections, nsec, img + table + (size_t)i * 12u, &begin, &end, 0u)) {
            error = "invalid function extent, unwind record or exception handler";
            goto invalid;
        }
        if (i && begin < previous_end) {
            error = "runtime functions are unordered or overlap";
            goto invalid;
        }
        previous_end = end;
    }
    return 1;
invalid:
    if (getenv("XXDEBUGSCRIPT_DUMP_TRACE") != NULL) fprintf(stderr, "[xxdebugscript] PE exception rejected: %s\n", error);
    js_throw(s->js, "PE exception: %s", error);
    return 0;
}

#undef REB_EXCEPTION_LIMIT
