#ifndef STACK_SCANNER_H
#define STACK_SCANNER_H

/*
 * stack_scanner.h
 *
 * Heuristic stack scanner — walks the raw stack bytes looking for
 * code addresses that fall within known executable modules.
 *
 * No DWARF, no frame pointers, no symbol files required.
 *
 * Tasks 7.1–7.3.
 */

#include <stdint.h>

#include "module_map.h"
#include "thread_extract.h"

/* -------------------------------------------------------------------------
 * FrameEntry — one stack frame candidate (task 7.1)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint64_t           addr;    /* Return address (or PC for frame 0) */
    const ModuleEntry* module;  /* Owning module, or nullptr if unknown */
} FrameEntry;

/* -------------------------------------------------------------------------
 * MAX_FRAMES — maximum number of frames stored (from tasks.md)
 * -------------------------------------------------------------------------*/
#define MAX_FRAMES 64

/* -------------------------------------------------------------------------
 * scan_stack
 *
 * Populates frames[0..MAX_FRAMES-1] and sets *nframes_out.
 *
 * Frame 0 is always ctx->pc (no validation required).
 * Frame 1 is ctx->lr adjusted to point inside the call instruction.
 * Subsequent frames are found by scanning the raw stack data word-by-word.
 *
 * Filtering pipeline per stack word:
 *   1. Non-zero
 *   2. Executable range (is_executable)
 *   3. Not already seen (full dedup across all accepted frames)
 *   4. BL/BLR/BLX back-look — confirms 4 bytes before the return address
 *      encode a call instruction by reading the stripped ELF on disk.
 *      Skipped when call_check == false or the binary is not accessible.
 *
 * Parameters:
 *   md          — memory-mapped minidump
 *   ctx         — crash context from thread_context_extract()
 *   mm          — module registry
 *   minfo       — memory-info list (may have count == 0)
 *   frames      — caller-provided output array of length MAX_FRAMES
 *   nframes_out — number of valid entries written into frames[]
 *   call_check  — enable BL back-look (default true; disable with
 *                 --no-call-check when running without device binaries)
 * -------------------------------------------------------------------------*/
void scan_stack(const MdMap*       md,
                const CrashContext* ctx,
                const ModuleMap*   mm,
                const MemInfoList* minfo,
                FrameEntry         frames[MAX_FRAMES],
                int*               nframes_out,
                bool               call_check = true);

#endif /* STACK_SCANNER_H */
