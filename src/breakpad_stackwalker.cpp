/*
 * breakpad_stackwalker.cpp
 *
 * Entry point — processes a single minidump file and prints:
 *   1. A backtrace, one frame per line.
 *   2. A 32-bit crash fingerprint.
 *
 * Usage:
 *   breakpad-stackwalker <minidump.dmp>
 *
 * Exit codes:
 *   0 — success
 *   1 — usage / I/O error
 *   2 — parse error (malformed / unsupported minidump)
 *
 * Tasks 9.1–9.6.
 */

#include "minidump_map.h"
#include "stream_index.h"
#include "module_map.h"
#include "thread_extract.h"
#include "stack_scanner.h"
#include "fingerprint.h"
#include "log.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Static storage — everything lives on the stack; no heap needed.
 * ========================================================================= */
static ModuleMap    g_modules;
static MemInfoList  g_meminfo;
static CrashContext g_ctx;
static FrameEntry   g_frames[MAX_FRAMES];
static int          g_nframes;
/* Fingerprint input string.  Worst-case for MAX_FRAMES=64 with 40-char
 * ELF build-IDs: 64 × ~70 bytes ≈ 4500 bytes.  Use 16384 for headroom. */
static char         g_fp_string[16384];

/* Global verbose flag — set to true by -v / --verbose CLI argument.
 * Defined here; declared extern in log.h so other TUs can read it. */
bool g_verbose = false;
/* =========================================================================
 * print_frame  — human-readable frame line
 * ========================================================================= */
static void print_frame(int index, const FrameEntry* f) {
    if (f->module) {
        uint64_t offset = f->addr - f->module->base;
        printf("  #%-3d %s + 0x%llx  [%s]\n",
               index,
               f->module->name,
               (unsigned long long)offset,
               f->module->build_id[0] ? f->module->build_id : "no-id");
    } else {
        printf("  #%-3d <unknown> @ 0x%llx\n",
               index,
               (unsigned long long)f->addr);
    }
}

/* =========================================================================
 * main  (tasks 9.1–9.6)
 * ========================================================================= */
int main(int argc, char** argv) {
    /* Task 9.1 — argument parsing.
     *
     * Flags (may appear in any order before the filename):
     *   -v | --verbose        emit [DBG] trace lines to stderr
     *   --no-call-check       disable BL/BLX back-look instruction check
     *                         (use when running without access to device binaries)
     */
    int  argi        = 1;
    bool call_check  = true;   /* BL back-look on by default */
    bool use_build_id = true;  /* include build-id in fingerprint by default */

    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "-v") == 0 ||
            strcmp(argv[argi], "--verbose") == 0) {
            g_verbose = true;
        } else if (strcmp(argv[argi], "--no-call-check") == 0) {
            call_check = false;
        } else if (strcmp(argv[argi], "--no-build-id") == 0) {
            use_build_id = false;
        } else {
            fprintf(stderr, "warning: unknown flag '%s' — ignored\n", argv[argi]);
        }
        ++argi;
    }

    if (argi >= argc) {
        fprintf(stderr,
                "usage: %s [-v|--verbose] [--no-call-check] [--no-build-id]"
                " <minidump.dmp>\n",
                argv[0]);
        return 1;
    }
    const char* dmp_path = argv[argi];

    DLOG("opening: %s  (call_check=%s  use_build_id=%s)\n",
         dmp_path, call_check ? "on" : "off", use_build_id ? "on" : "off");

    /* Task 9.2 — open minidump */
    MdMap md;
    int rc = md_map_open(dmp_path, &md);
    if (rc != MD_OK) {
        fprintf(stderr, "error: cannot open '%s' (code %d)\n", dmp_path, rc);
        return 1;
    }
    DLOG("mapped %zu bytes\n", md.length);

    /* Task 9.3 — build stream index */
    StreamIndex idx;
    memset(&idx, 0, sizeof(idx));
    rc = stream_index_build(&md, &idx);
    if (rc != MD_OK) {
        fprintf(stderr, "error: failed to parse stream directory\n");
        md_map_close(&md);
        return 2;
    }
    DLOG("stream index built\n");

    /* Task 9.4 — build module + memory-info maps */
    rc = module_map_build(&md, &idx, &g_modules, &g_meminfo);
    if (rc != MD_OK) {
        fprintf(stderr, "error: failed to build module map\n");
        md_map_close(&md);
        return 2;
    }
    DLOG("%d module(s) loaded, %d mem-info region(s)\n",
         g_modules.count, g_meminfo.count);

    /* Task 9.5 — extract crash context */
    rc = thread_context_extract(&md, &idx, &g_ctx);
    if (rc != MD_OK) {
        fprintf(stderr, "error: failed to extract crash context\n");
        md_map_close(&md);
        return 2;
    }
    DLOG("crash: thread=%u signal=%u code=%u arch=%s\n",
         g_ctx.thread_id, g_ctx.signal_number, g_ctx.signal_code,
         g_ctx.is_arm64 ? "ARM64" : "ARM32");
    DLOG("registers: PC=0x%llx SP=0x%llx LR=0x%llx\n",
         (unsigned long long)g_ctx.pc,
         (unsigned long long)g_ctx.sp,
         (unsigned long long)g_ctx.lr);

    /* Task 9.6 — heuristic stack scan */
    scan_stack(&md, &g_ctx, &g_modules, &g_meminfo, g_frames, &g_nframes,
               call_check);
    DLOG("stack scan complete: %d frame(s)\n", g_nframes);

    /* ------------------------------------------------------------------ *
     * Output
     * ------------------------------------------------------------------ */
    printf("signal %u (code %u)\n", g_ctx.signal_number, g_ctx.signal_code);
    printf("Backtrace (%d frame%s):\n",
           g_nframes, g_nframes == 1 ? "" : "s");

    for (int i = 0; i < g_nframes; ++i)
        print_frame(i, &g_frames[i]);

    uint32_t fp = compute_fingerprint(&g_ctx, g_frames, g_nframes,
                                       g_fp_string, sizeof(g_fp_string),
                                       use_build_id);
    printf("FINGERPRINT: %08x\n", fp);

    md_map_close(&md);
    return 0;
}
