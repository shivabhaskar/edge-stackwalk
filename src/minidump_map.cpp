/*
 * minidump_map.cpp
 *
 * Tasks 3.1–3.4 implementation.
 * Uses mmap(MAP_PRIVATE | MAP_POPULATE) for zero-copy access to the file.
 */

#include "minidump_map.h"
#include "breakpad_types.h"

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * md_ptr — bounds-checked accessor (task 3.4)
 * -------------------------------------------------------------------------*/
const uint8_t* md_ptr(const MdMap* md, uint32_t rva, size_t size) {
    /* Guard against overflow in the addition: rva + size could wrap. */
    if (size == 0) return md->data + rva;   /* zero-size requests are valid */
    if ((uint64_t)rva + (uint64_t)size > (uint64_t)md->length) return nullptr;
    return md->data + rva;
}

/* -------------------------------------------------------------------------
 * md_map_open (task 3.2)
 * -------------------------------------------------------------------------*/
int md_map_open(const char* path, MdMap* out) {
    out->data   = nullptr;
    out->length = 0;
    out->fd     = -1;

    /* Open the file read-only. */
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "error: cannot open '%s'\n", path);
        return MD_ERR_IO;
    }

    /* Determine file size. */
    struct stat st;
    if (fstat(fd, &st) < 0) {
        fprintf(stderr, "error: fstat failed on '%s'\n", path);
        close(fd);
        return MD_ERR_IO;
    }

    if (st.st_size < (off_t)sizeof(MDRawHeader)) {
        fprintf(stderr, "error: file too small to be a minidump (%lld bytes)\n",
                (long long)st.st_size);
        close(fd);
        return MD_ERR_PARSE;
    }

    size_t length = (size_t)st.st_size;

    /* Map the file. MAP_POPULATE pre-faults the pages — good for sequential
     * forward scan workloads typical of minidump parsing.               */
    void* base = mmap(nullptr, length, PROT_READ,
                      MAP_PRIVATE | MAP_POPULATE, fd, 0);
    if (base == MAP_FAILED) {
        fprintf(stderr, "error: mmap failed for '%s'\n", path);
        close(fd);
        return MD_ERR_IO;
    }

    out->data   = static_cast<const uint8_t*>(base);
    out->length = length;
    out->fd     = fd;

    /* Validate the minidump magic (task 3.2). */
    const MDRawHeader* hdr = reinterpret_cast<const MDRawHeader*>(out->data);
    uint32_t sig = le32toh(hdr->signature);
    if (sig != MD_HEADER_SIGNATURE) {
        fprintf(stderr, "error: not a minidump file (bad magic 0x%08x)\n", sig);
        md_map_close(out);
        return MD_ERR_PARSE;
    }

    return MD_OK;
}

/* -------------------------------------------------------------------------
 * md_map_close (task 3.3)
 * -------------------------------------------------------------------------*/
void md_map_close(MdMap* m) {
    if (m->data != nullptr && m->data != MAP_FAILED) {
        munmap(const_cast<uint8_t*>(m->data), m->length);
        m->data = nullptr;
    }
    if (m->fd >= 0) {
        close(m->fd);
        m->fd = -1;
    }
    m->length = 0;
}
