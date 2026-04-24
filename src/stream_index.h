#ifndef STREAM_INDEX_H
#define STREAM_INDEX_H

/*
 * stream_index.h
 *
 * Builds a fast lookup table from the minidump directory so any stream
 * can be found in O(1) by stream type.
 *
 * Tasks 4.1–4.4.
 */

#include <stdint.h>
#include <stdbool.h>

#include "minidump_map.h"

/*
 * We only care about a small set of stream types.  Map each to a compact
 * slot index to avoid a hash table or linear scan at query time.
 */
#define SIDX_THREAD_LIST       0
#define SIDX_MODULE_LIST       1
#define SIDX_EXCEPTION         2
#define SIDX_MEMORY_INFO_LIST  3
#define SIDX_SYSTEM_INFO       4
#define SIDX_COUNT             5   /* total number of tracked slots */

/*
 * StreamEntry — the location descriptor for one tracked stream.
 * rva == 0 && data_size == 0 means the stream was not present.
 */
typedef struct {
    uint32_t rva;
    uint32_t data_size;
} StreamEntry;

/*
 * StreamIndex — compact fixed array of tracked stream locations.
 */
typedef struct {
    StreamEntry slots[SIDX_COUNT];
} StreamIndex;

/*
 * stream_index_build — iterate the minidump directory and populate idx.
 *
 * Unknown stream types are silently skipped.
 * If a directory entry's RVA+DataSize exceeds the file length, a warning
 * is printed to stderr and that entry is skipped.
 *
 * Returns MD_OK always (individual entries may be missing/zero).
 */
int stream_index_build(const MdMap* md, StreamIndex* idx);

/*
 * stream_find — look up a tracked stream by slot index (SIDX_* constant).
 *
 * Returns true and fills *rva_out / *size_out if the stream is present.
 * Returns false if the stream was not found in the minidump.
 */
bool stream_find(const StreamIndex* idx, int slot,
                 uint32_t* rva_out, uint32_t* size_out);

#endif /* STREAM_INDEX_H */
