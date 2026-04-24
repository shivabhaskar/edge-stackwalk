#ifndef MINIDUMP_MAP_H
#define MINIDUMP_MAP_H

/*
 * minidump_map.h
 *
 * Maps a minidump file into read-only virtual memory and provides a
 * single bounds-checked pointer accessor used by all other modules.
 *
 * Tasks 3.1–3.4.
 */

#include <stdint.h>
#include <stddef.h>

/* Return codes */
#define MD_OK            0
#define MD_ERR_IO        1   /* I/O or system call failure   — exit(2) */
#define MD_ERR_PARSE     2   /* Minidump format/bounds error — exit(1) */

/*
 * MdMap — an mmap'd view of one minidump file.
 * All downstream code holds a const pointer to this; do not copy it.
 */
typedef struct {
    const uint8_t* data;    /* Base address of the mapped region */
    size_t         length;  /* Length of the mapped region in bytes */
    int            fd;      /* Open file descriptor (kept for munmap lifetime) */
} MdMap;

/*
 * md_map_open — map 'path' into memory and validate the header magic.
 *
 * Returns MD_OK on success; MD_ERR_IO on file-open/mmap failures;
 * MD_ERR_PARSE if the file is too small or the magic is wrong.
 * On failure, no resources are left open.
 */
int md_map_open(const char* path, MdMap* out);

/*
 * md_map_close — unmap and close the file.
 * Safe to call even if md_map_open returned an error (checks for NULL data).
 */
void md_map_close(MdMap* m);

/*
 * md_ptr — bounds-checked accessor.
 *
 * Returns a pointer to md->data + rva if the range [rva, rva+size) lies
 * entirely within [0, md->length), otherwise returns NULL.
 *
 * All callers MUST check the return value before dereferencing.
 */
const uint8_t* md_ptr(const MdMap* md, uint32_t rva, size_t size);

#endif /* MINIDUMP_MAP_H */
