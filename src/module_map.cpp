/*
 * module_map.cpp
 *
 * Tasks 5.1–5.7 implementation.
 */

#include "module_map.h"
#include "breakpad_types.h"
#include "minidump_map.h"
#include "log.h"

#include <stdio.h>
#include <string.h>
#include <stddef.h>

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

/*
 * utf16le_to_utf8  — convert a UTF-16LE string of 'nwords' uint16_t code units
 * to a null-terminated UTF-8 string in 'out' (capacity 'outsz').
 *
 * Only handles the BMP (U+0000–U+FFFF): sufficient for filesystem paths.
 * Characters outside the BMP are replaced with '?'.
 */
static void utf16le_to_utf8(const uint8_t* src, uint32_t byte_len,
                             char* out, size_t outsz) {
    size_t wi = 0;
    uint32_t nwords = byte_len / 2;

    for (uint32_t i = 0; i < nwords && wi + 4 < outsz; ++i) {
        uint16_t ch = read_le16(src + i * 2);

        if (ch == 0) break;  /* null terminator */

        if (ch < 0x80) {
            out[wi++] = (char)ch;
        } else if (ch < 0x800) {
            out[wi++] = (char)(0xC0 | (ch >> 6));
            out[wi++] = (char)(0x80 | (ch & 0x3F));
        } else {
            /* U+0800–U+FFFF: 3-byte UTF-8 */
            out[wi++] = (char)(0xE0 | (ch >> 12));
            out[wi++] = (char)(0x80 | ((ch >> 6) & 0x3F));
            out[wi++] = (char)(0x80 | (ch & 0x3F));
        }
    }
    out[wi] = '\0';
}

/*
 * basename_from_path — point past the last '/' or '\\' in a path string.
 * Returns src unchanged if no separator is found.
 */
static const char* basename_from_path(const char* path) {
    const char* p = path;
    for (const char* q = path; *q; ++q) {
        if (*q == '/' || *q == '\\') p = q + 1;
    }
    return p;
}

/*
 * extract_build_id — read the cv_record and fill build_id_out.
 *
 * Handles:
 *   MD_CVINFOPDB70_SIGNATURE ('SDSR'): formats GUID + age
 *   MD_CVINFOELF_SIGNATURE   ('BpEL'): formats raw bytes as hex
 *
 * On failure or unknown format, build_id_out is set to "".
 */
static void extract_build_id(const MdMap* md,
                             const MDLocationDescriptor* cv_loc,
                             char* build_id_out, size_t build_id_sz) {
    build_id_out[0] = '\0';

    if (cv_loc->data_size < 4) return;  /* too small for a signature */

    const uint8_t* cv = md_ptr(md, cv_loc->rva, cv_loc->data_size);
    if (!cv) return;

    uint32_t sig = read_le32(cv);

    if (sig == MD_CVINFOPDB70_SIGNATURE) {
        /* PDB70: signature = GUID (16 bytes) + age (4 bytes) */
        if (cv_loc->data_size < sizeof(MDCVInfoPDB70_Base)) return;

        const MDCVInfoPDB70_Base* pdb =
            reinterpret_cast<const MDCVInfoPDB70_Base*>(cv);

        uint32_t d1 = le32toh(pdb->signature.data1);
        uint16_t d2 = le16toh(pdb->signature.data2);
        uint16_t d3 = le16toh(pdb->signature.data3);
        uint32_t age = le32toh(pdb->age);

        snprintf(build_id_out, build_id_sz,
                 "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%u",
                 d1, d2, d3,
                 pdb->signature.data4[0], pdb->signature.data4[1],
                 pdb->signature.data4[2], pdb->signature.data4[3],
                 pdb->signature.data4[4], pdb->signature.data4[5],
                 pdb->signature.data4[6], pdb->signature.data4[7],
                 age);

    } else if (sig == MD_CVINFOELF_SIGNATURE) {
        /* ELF build-id: variable-length bytes after the 4-byte signature */
        uint32_t id_len = cv_loc->data_size - 4;
        if (id_len == 0) return;

        const uint8_t* id_bytes = cv + 4;
        size_t wi = 0;
        for (uint32_t k = 0; k < id_len && wi + 2 < build_id_sz; ++k) {
            static const char hex[] = "0123456789abcdef";
            build_id_out[wi++] = hex[(id_bytes[k] >> 4) & 0xF];
            build_id_out[wi++] = hex[id_bytes[k] & 0xF];
        }
        build_id_out[wi] = '\0';
    }
    /* Other formats: leave build_id as "" */
}

/* =========================================================================
 * module_map_build  (tasks 5.3, 5.4, 5.6)
 * ========================================================================= */
int module_map_build(const MdMap* md,
                     const StreamIndex* idx,
                     ModuleMap*  mm,
                     MemInfoList* minfo) {
    memset(mm,    0, sizeof(*mm));
    memset(minfo, 0, sizeof(*minfo));

    /* ------------------------------------------------------------------
     * 1. Module list (task 5.3)
     * ------------------------------------------------------------------ */
    uint32_t mod_rva, mod_sz;
    if (stream_find(idx, SIDX_MODULE_LIST, &mod_rva, &mod_sz)) {

        const uint8_t* mod_base = md_ptr(md, mod_rva, mod_sz);
        if (mod_base && mod_sz >= sizeof(MDRawModuleList)) {

            const MDRawModuleList* ml =
                reinterpret_cast<const MDRawModuleList*>(mod_base);
            uint32_t n = le32toh(ml->number_of_modules);

            if (n > MAX_MODULES) {
                fprintf(stderr,
                        "warning: module table full — %u modules found, "
                        "only first %u loaded\n", n, (uint32_t)MAX_MODULES);
                n = MAX_MODULES;
            }

            for (uint32_t i = 0; i < n; ++i) {
                uint32_t entry_offset = (uint32_t)sizeof(MDRawModuleList)
                                      + i * MD_MODULE_SIZE;
                const uint8_t* ep = md_ptr(md,
                    mod_rva + entry_offset, MD_MODULE_SIZE);
                if (!ep) break;

                const MDRawModule* raw =
                    reinterpret_cast<const MDRawModule*>(ep);

                ModuleEntry* e = &mm->entries[mm->count++];
                e->base = le64toh(raw->base_of_image);
                e->size = le32toh(raw->size_of_image);

                /* Module name — UTF-16LE MDString (task 5.3) */
                uint32_t name_rva = le32toh(raw->module_name_rva);
                const uint8_t* np = md_ptr(md, name_rva, sizeof(MDString));
                if (np) {
                    const MDString* ms =
                        reinterpret_cast<const MDString*>(np);
                    uint32_t blen = le32toh(ms->length);
                    const uint8_t* chars = md_ptr(md,
                        name_rva + (uint32_t)sizeof(MDString), blen);
                    if (chars) {
                        char full_path[256] = {0};
                        utf16le_to_utf8(chars, blen, full_path,
                                        sizeof(full_path));
                        const char* bn = basename_from_path(full_path);
                        size_t copy_len = strlen(bn);
                        if (copy_len >= sizeof(e->name))
                            copy_len = sizeof(e->name) - 1;
                        memcpy(e->name, bn, copy_len);
                        e->name[copy_len] = '\0';

                        /* Store full path for BL back-look (stack_scanner) */
                        size_t path_len = strlen(full_path);
                        if (path_len >= sizeof(e->path))
                            path_len = sizeof(e->path) - 1;
                        memcpy(e->path, full_path, path_len);
                        e->path[path_len] = '\0';
                    }
                }

                /* Build-ID from cv_record (task 5.4).
                 * Must not take address of packed struct member directly —
                 * copy the MDLocationDescriptor fields into a local first. */
                MDLocationDescriptor cv_loc;
                cv_loc.data_size = le32toh(raw->cv_record.data_size);
                cv_loc.rva       = le32toh(raw->cv_record.rva);
                extract_build_id(md, &cv_loc,
                                  e->build_id, sizeof(e->build_id));

                DLOG("module[%u]: %s  base=0x%llx  size=0x%llx  build_id=%s\n",
                     mm->count - 1, e->name,
                     (unsigned long long)e->base,
                     (unsigned long long)e->size,
                     e->build_id[0] ? e->build_id : "(none)");
            }
        }
    }

    /* ------------------------------------------------------------------
     * 2. Memory info list (task 5.6)
     * ------------------------------------------------------------------ */
    uint32_t mi_rva, mi_sz;
    if (stream_find(idx, SIDX_MEMORY_INFO_LIST, &mi_rva, &mi_sz)) {

        const uint8_t* mi_base = md_ptr(md, mi_rva, mi_sz);
        if (mi_base && mi_sz >= sizeof(MDRawMemoryInfoList)) {

            const MDRawMemoryInfoList* mil =
                reinterpret_cast<const MDRawMemoryInfoList*>(mi_base);
            uint32_t hdr_sz   = le32toh(mil->size_of_header);
            uint32_t entry_sz = le32toh(mil->size_of_entry);
            uint64_t nentries = le64toh(mil->number_of_entries);

            /* Sanity: entry size must be at least our struct size. */
            if (entry_sz < sizeof(MDRawMemoryInfo)) entry_sz = sizeof(MDRawMemoryInfo);

            for (uint64_t i = 0; i < nentries; ++i) {
                if (minfo->count >= MAX_MEM_INFO) break;

                uint64_t off = (uint64_t)hdr_sz + i * entry_sz;
                if (off + sizeof(MDRawMemoryInfo) > mi_sz) break;

                const uint8_t* ep = md_ptr(md,
                    (uint32_t)(mi_rva + off), sizeof(MDRawMemoryInfo));
                if (!ep) break;

                const MDRawMemoryInfo* raw =
                    reinterpret_cast<const MDRawMemoryInfo*>(ep);

                MemInfoEntry* me = &minfo->entries[minfo->count++];
                me->base       = le64toh(raw->base_address);
                me->size       = le64toh(raw->region_size);
                me->protection = le32toh(raw->protection);

                DLOG("meminfo[%d]: base=0x%llx size=0x%llx prot=0x%x%s\n",
                     minfo->count - 1,
                     (unsigned long long)me->base,
                     (unsigned long long)me->size,
                     me->protection,
                     (me->protection & (MD_MEMORY_PROTECT_EXECUTE |
                                        MD_MEMORY_PROTECT_EXECUTE_READ |
                                        MD_MEMORY_PROTECT_EXECUTE_READWRITE |
                                        MD_MEMORY_PROTECT_EXECUTE_WRITECOPY))
                         ? " [exec]" : "");
            }
        }
    }

    return MD_OK;
}

/* =========================================================================
 * module_map_find  (task 5.5) — linear scan, O(n)
 * ========================================================================= */
const ModuleEntry* module_map_find(const ModuleMap* mm, uint64_t addr) {
    for (int i = 0; i < mm->count; ++i) {
        const ModuleEntry* e = &mm->entries[i];
        if (addr >= e->base && addr < e->base + e->size)
            return e;
    }
    return nullptr;
}

/* =========================================================================
 * is_executable  (task 5.7)
 * ========================================================================= */
bool is_executable(const MemInfoList* minfo,
                   const ModuleMap*   mm,
                   uint64_t           addr) {
    static const uint32_t EXEC_MASK =
        MD_MEMORY_PROTECT_EXECUTE |
        MD_MEMORY_PROTECT_EXECUTE_READ |
        MD_MEMORY_PROTECT_EXECUTE_READWRITE |
        MD_MEMORY_PROTECT_EXECUTE_WRITECOPY;

    if (minfo->count > 0) {
        /* MemoryInfoList is present — use it for authoritative answer. */
        for (int i = 0; i < minfo->count; ++i) {
            const MemInfoEntry* e = &minfo->entries[i];
            if (addr >= e->base && addr < e->base + e->size)
                return (e->protection & EXEC_MASK) != 0;
        }
        return false;  /* not found in any region */
    }

    /* Fallback: any address within a known module is considered executable. */
    return module_map_find(mm, addr) != nullptr;
}
