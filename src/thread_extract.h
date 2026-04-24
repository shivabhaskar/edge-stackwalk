#ifndef THREAD_EXTRACT_H
#define THREAD_EXTRACT_H

/*
 * thread_extract.h
 *
 * Extracts crash context (exception info + CPU registers + stack bounds)
 * for the crashing thread from a minidump.
 *
 * Tasks 6.1–6.5.
 */

#include <stdint.h>
#include <stdbool.h>

#include "minidump_map.h"
#include "stream_index.h"

/* -------------------------------------------------------------------------
 * CrashContext — crash context for the crashing thread (task 6.1)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t thread_id;

    /* From MDRawExceptionStream */
    uint32_t signal_number;   /* exception_record.exception_code  */
    uint32_t signal_code;     /* exception_record.exception_flags */

    /* CPU registers from the thread's context record */
    uint64_t pc;
    uint64_t sp;
    uint64_t lr;

    bool is_arm64;  /* false → ARM32, true → ARM64 */

    /* Stack memory segment for the crashing thread */
    uint64_t  stack_start;     /* start_of_memory_range from MDRawThread */
    uint32_t  stack_rva;       /* rva to the raw stack bytes in the file   */
    uint32_t  stack_data_size; /* size in bytes of the raw stack block     */
} CrashContext;

/* -------------------------------------------------------------------------
 * thread_context_extract
 *
 * Populates *ctx from the EXCEPTION and THREAD_LIST streams in *md.
 *
 *   1. Reads MDRawExceptionStream → thread_id, signal_number, signal_code,
 *      and the thread_context RVA.
 *   2. Locates the matching MDRawThread in the thread list to get stack bounds.
 *   3. Parses MDRawContextARM / MDRawContextARM64 to extract PC/SP/LR.
 *
 * Returns MD_OK on success.
 * Returns MD_ERR_PARSE if the required streams are missing or malformed.
 * -------------------------------------------------------------------------*/
int thread_context_extract(const MdMap*     md,
                           const StreamIndex* idx,
                           CrashContext*    ctx);

#endif /* THREAD_EXTRACT_H */
