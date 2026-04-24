#ifndef MODULE_MAP_H
#define MODULE_MAP_H

/*
 * module_map.h
 *
 * Builds an in-memory registry of loaded modules from MDRawModuleList and
 * optionally from MDRawMemoryInfoList for executable-range detection.
 *
 * Tasks 5.1–5.7.
 */

#include <stdint.h>
#include <stdbool.h>

#include "minidump_map.h"
#include "stream_index.h"

/* -------------------------------------------------------------------------
 * Sizing constants
 * -------------------------------------------------------------------------*/
#define MAX_MODULES  256
#define MAX_MEM_INFO 512

/* -------------------------------------------------------------------------
 * ModuleEntry — one loaded module (task 5.1)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint64_t base;          /* Base address in the crashed process */
    uint64_t size;          /* Size in bytes */
    char     name[128];     /* Null-terminated UTF-8 basename        */
    char     build_id[96];  /* Null-terminated build-ID string       */
    char     path[256];     /* Full filesystem path (for BL check)   */
} ModuleEntry;

/* -------------------------------------------------------------------------
 * ModuleMap — fixed-size array of modules (task 5.2)
 * -------------------------------------------------------------------------*/
typedef struct {
    ModuleEntry entries[MAX_MODULES];
    int         count;
} ModuleMap;

/* -------------------------------------------------------------------------
 * MemInfoEntry — one entry from MDRawMemoryInfoList (task 5.6)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint64_t base;
    uint64_t size;
    uint32_t protection;  /* MDMemoryProtection flags */
} MemInfoEntry;

/* -------------------------------------------------------------------------
 * MemInfoList — fixed-size array of memory regions (task 5.6)
 * -------------------------------------------------------------------------*/
typedef struct {
    MemInfoEntry entries[MAX_MEM_INFO];
    int          count;
} MemInfoList;

/* -------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------*/

/*
 * module_map_build — parse MDRawModuleList (and MDRawMemoryInfoList if
 * present) from the minidump and fill 'mmap_out' and 'minfo_out'.
 *
 * Always returns MD_OK; any individual truncation issues are logged to stderr.
 */
int module_map_build(const MdMap* md,
                     const StreamIndex* idx,
                     ModuleMap*  mmap_out,
                     MemInfoList* minfo_out);

/*
 * module_map_find — return a pointer to the first ModuleEntry whose address
 * range [base, base+size) contains 'addr', or NULL if none.
 */
const ModuleEntry* module_map_find(const ModuleMap* mm, uint64_t addr);

/*
 * is_executable — returns true if 'addr' lies in an executable memory region.
 *
 *   - If minfo->count > 0,  the MDRawMemoryInfoList protection flags are checked
 *     (execute bits: 0x10, 0x20, 0x40, 0x80).
 *   - If minfo->count == 0, falls back to module-range membership (any addr in
 *     a known module is considered potentially executable).
 */
bool is_executable(const MemInfoList* minfo,
                   const ModuleMap*   mm,
                   uint64_t           addr);

#endif /* MODULE_MAP_H */
