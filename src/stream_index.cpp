/*
 * stream_index.cpp
 *
 * Tasks 4.1–4.4 implementation.
 */

#include "stream_index.h"
#include "breakpad_types.h"
#include "minidump_map.h"

#include "log.h"
#include <stdio.h>
#include <string.h>

/* Human-readable stream type name for debug output */
static const char* stream_type_name(uint32_t type) {
    switch (type) {
        case MD_THREAD_LIST_STREAM:      return "ThreadList";
        case MD_MODULE_LIST_STREAM:      return "ModuleList";
        case MD_EXCEPTION_STREAM:        return "Exception";
        case MD_MEMORY_INFO_LIST_STREAM: return "MemoryInfoList";
        case MD_SYSTEM_INFO_STREAM:      return "SystemInfo";
        default:                         return "(unknown)";
    }
}

/* Map a Breakpad stream type constant to our compact slot index.
 * Returns -1 for unrecognised types (silently skip). */
static int stream_type_to_slot(uint32_t type) {
    switch (type) {
        case MD_THREAD_LIST_STREAM:      return SIDX_THREAD_LIST;
        case MD_MODULE_LIST_STREAM:      return SIDX_MODULE_LIST;
        case MD_EXCEPTION_STREAM:        return SIDX_EXCEPTION;
        case MD_MEMORY_INFO_LIST_STREAM: return SIDX_MEMORY_INFO_LIST;
        case MD_SYSTEM_INFO_STREAM:      return SIDX_SYSTEM_INFO;
        default:                         return -1;
    }
}

/* -------------------------------------------------------------------------
 * stream_index_build (tasks 4.2, 4.4)
 * -------------------------------------------------------------------------*/
int stream_index_build(const MdMap* md, StreamIndex* idx) {
    memset(idx, 0, sizeof(*idx));

    /* Read the header — already validated magic in md_map_open. */
    const MDRawHeader* hdr =
        reinterpret_cast<const MDRawHeader*>(md_ptr(md, 0, sizeof(MDRawHeader)));
    if (!hdr) return MD_ERR_PARSE;   /* shouldn't happen after md_map_open */

    uint32_t count  = le32toh(hdr->stream_count);
    uint32_t dir_rva = le32toh(hdr->stream_directory_rva);

    /* Bounds-check: the entire directory must fit in the file. */
    if (md_ptr(md, dir_rva, (size_t)count * sizeof(MDRawDirectory)) == nullptr) {
        fprintf(stderr, "warning: stream directory extends beyond file\n");
        /* Clamp to however many entries do fit. */
        count = (uint32_t)((md->length - dir_rva) / sizeof(MDRawDirectory));
    }

    for (uint32_t i = 0; i < count; ++i) {
        uint32_t entry_rva = dir_rva + i * (uint32_t)sizeof(MDRawDirectory);
        const MDRawDirectory* entry = reinterpret_cast<const MDRawDirectory*>(
            md_ptr(md, entry_rva, sizeof(MDRawDirectory)));
        if (!entry) break;  /* shouldn't happen after the clamp above */

        uint32_t stype    = le32toh(entry->stream_type);
        uint32_t data_rva = le32toh(entry->location.rva);
        uint32_t data_sz  = le32toh(entry->location.data_size);

        DLOG("stream dir[%u]: type=0x%x (%s) rva=0x%x size=%u\n",
             i, stype, stream_type_name(stype), data_rva, data_sz);

        /* Bounds-check the stream data itself (task 4.4). */
        if (data_sz > 0 && md_ptr(md, data_rva, data_sz) == nullptr) {
            fprintf(stderr,
                    "warning: stream type %u at rva 0x%x size %u "
                    "extends beyond file — skipping\n",
                    stype, data_rva, data_sz);
            continue;
        }

        int slot = stream_type_to_slot(stype);
        if (slot < 0) {
            DLOG("  -> not tracked, skipping\n");
            continue;  /* unknown type — silently skip */
        }

        idx->slots[slot].rva       = data_rva;
        idx->slots[slot].data_size = data_sz;
    }

    return MD_OK;
}

/* -------------------------------------------------------------------------
 * stream_find (task 4.3)
 * -------------------------------------------------------------------------*/
bool stream_find(const StreamIndex* idx, int slot,
                 uint32_t* rva_out, uint32_t* size_out) {
    if (slot < 0 || slot >= SIDX_COUNT) return false;
    if (idx->slots[slot].data_size == 0 && idx->slots[slot].rva == 0)
        return false;
    if (rva_out)  *rva_out  = idx->slots[slot].rva;
    if (size_out) *size_out = idx->slots[slot].data_size;
    return true;
}
