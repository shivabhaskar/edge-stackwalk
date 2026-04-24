#ifndef FINGERPRINT_H
#define FINGERPRINT_H

/*
 * fingerprint.h
 *
 * Crash fingerprinting — assembles a stable string from frame addresses
 * and hashes it to produce a 32-bit fingerprint.
 *
 *   Default hashing  : CRC32 (hardware-accelerated on ARMv8 with CRC ext)
 *   Optional hashing : MurmurHash3 (compile with -DFINGERPRINT_MURMUR)
 *
 * Tasks 8.1–8.5.
 */

#include <stdint.h>
#include <stddef.h>

#include "thread_extract.h"
#include "stack_scanner.h"

/* -------------------------------------------------------------------------
 * format_frame  (task 8.1)
 *
 * Writes a pipe-delimited frame token into buf:
 *   use_build_id=true  :  "|<name>|<build_id>|<offset_hex>|"
 *   use_build_id=false :  "|<name>||<offset_hex>|"  (version-blind)
 *   unknown module     :  returns 0 (frame skipped in hash, shown in trace)
 *
 * Returns the number of bytes written (not including NUL), like snprintf.
 * -------------------------------------------------------------------------*/
int format_frame(const FrameEntry* frame, char* buf, size_t bufsz,
                 bool use_build_id = true);

/* -------------------------------------------------------------------------
 * compute_fingerprint  (tasks 8.4, 8.5)
 *
 * Builds the fingerprint string:
 *   "<signal_number>:<signal_code>|<frame0>|<frame1>|..."
 * and hashes it to yield a 32-bit value.
 *
 * use_build_id — include ELF build-id in each frame token (default true).
 *   Pass false (--no-build-id) to produce version-blind fingerprints useful
 *   for cross-firmware root-cause correlation or rapid dev-rebuild workflows.
 *
 * The raw input string is also written into *str_out (truncated to
 * str_bufsz-1 if necessary).
 * -------------------------------------------------------------------------*/
uint32_t compute_fingerprint(const CrashContext* ctx,
                             const FrameEntry*   frames,
                             int                 nframes,
                             char*               str_out,
                             size_t              str_bufsz,
                             bool                use_build_id = true);

#endif /* FINGERPRINT_H */
