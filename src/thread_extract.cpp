/*
 * thread_extract.cpp
 *
 * Tasks 6.2–6.5 implementation.
 */

#include "thread_extract.h"
#include "breakpad_types.h"
#include "minidump_map.h"
#include "stream_index.h"
#include "log.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal: extract PC/SP/LR from an ARM32 context (task 6.4)
 * ========================================================================= */
static int extract_regs_arm32(const MdMap*  md,
                               uint32_t      ctx_rva,
                               uint64_t*     pc_out,
                               uint64_t*     sp_out,
                               uint64_t*     lr_out) {
    const uint8_t* cp = md_ptr(md, ctx_rva, sizeof(MDRawContextARM));
    if (!cp) {
        fprintf(stderr, "thread_extract: ARM32 context out of bounds\n");
        return MD_ERR_PARSE;
    }

    const MDRawContextARM* ctx =
        reinterpret_cast<const MDRawContextARM*>(cp);

    uint32_t flags = le32toh(ctx->context_flags);
    if ((flags & MD_CONTEXT_ARM_CPU_MASK) != MD_CONTEXT_ARM) {
        fprintf(stderr, "thread_extract: unexpected context flags 0x%08X\n",
                flags);
        /* Not fatal — still try to extract registers. */
    }

    *pc_out = le32toh(ctx->iregs[MD_CONTEXT_ARM_REG_PC]);
    *sp_out = le32toh(ctx->iregs[MD_CONTEXT_ARM_REG_SP]);
    *lr_out = le32toh(ctx->iregs[MD_CONTEXT_ARM_REG_LR]);
    return MD_OK;
}

/* =========================================================================
 * Internal: extract PC/SP/LR from an ARM64 context (task 6.4)
 * ========================================================================= */
static int extract_regs_arm64(const MdMap*  md,
                               uint32_t      ctx_rva,
                               uint64_t*     pc_out,
                               uint64_t*     sp_out,
                               uint64_t*     lr_out) {
    /* Require only enough bytes to reach iregs[32] (PC).
     * Both new ARM64 (912 B) and old ARM64 (796 B) have context_flags/cpsr
     * in the first 8 bytes and iregs[33] at offset 8, so 8+33*8=272 bytes
     * is the safe minimum for both formats. */
    const uint8_t* cp = md_ptr(md, ctx_rva, 272u);
    if (!cp) {
        fprintf(stderr, "thread_extract: ARM64 context out of bounds\n");
        return MD_ERR_PARSE;
    }

    const MDRawContextARM64* ctx =
        reinterpret_cast<const MDRawContextARM64*>(cp);

    *pc_out = le64toh(ctx->iregs[MD_CONTEXT_ARM64_REG_PC]);
    *sp_out = le64toh(ctx->iregs[MD_CONTEXT_ARM64_REG_SP]);
    *lr_out = le64toh(ctx->iregs[MD_CONTEXT_ARM64_REG_LR]);
    return MD_OK;
}

/* =========================================================================
 * Internal: determine architecture via three sources (highest to lowest priority):
 *   1. MDRawSystemInfo.processor_architecture in the SystemInfo stream
 *   2. context_flags in the thread context record
 *   3. data_size of the context record
 *
 * Returns: 1 = ARM64 (new or old format),  0 = ARM32
 *
 * The old ARM64 format (context_flags = 0x80000000 | ..., size = 796) has
 * PC/SP/LR at the same byte offsets as the new ARM64 format, so
 * extract_regs_arm64 handles both.
 * ========================================================================= */
static int detect_arch(const MdMap*       md,
                       const StreamIndex*  idx,
                       uint32_t            ctx_rva,
                       uint32_t            ctx_data_size) {

    /* ---- 1. SystemInfo stream — most authoritative ---- */
    uint32_t si_rva, si_sz;
    if (stream_find(idx, SIDX_SYSTEM_INFO, &si_rva, &si_sz) && si_sz >= 2) {
        const uint8_t* sp = md_ptr(md, si_rva, 2);
        if (sp) {
            uint16_t arch = read_le16(sp);
            DLOG("SystemInfo.processor_architecture = 0x%04x\n", arch);
            switch (arch) {
                case MD_CPU_ARCHITECTURE_ARM:
                    DLOG("architecture: ARM32 (from SystemInfo)\n");
                    return 0;
                case MD_CPU_ARCHITECTURE_ARM64:
                case MD_CPU_ARCHITECTURE_ARM64_OLD:
                    DLOG("architecture: ARM64 (from SystemInfo, arch=0x%04x)\n", arch);
                    return 1;
                case MD_CPU_ARCHITECTURE_X86:
                    fprintf(stderr,
                            "warning: unsupported arch x86 in SystemInfo — "
                            "output will be incorrect\n");
                    return 0;
                case MD_CPU_ARCHITECTURE_AMD64:
                    fprintf(stderr,
                            "warning: unsupported arch AMD64 in SystemInfo — "
                            "output will be incorrect\n");
                    return 0;
                default:
                    DLOG("unrecognised processor_architecture=0x%04x "
                         "— falling back to context_flags\n", arch);
                    break; /* fall through to context_flags */
            }
        }
    }

    /* ---- 2. context_flags ---- */
    const uint8_t* cp = md_ptr(md, ctx_rva, 4);
    if (cp) {
        uint32_t flags = read_le32(cp);
        DLOG("context_flags (low 32 bits) = 0x%08x\n", flags);

        if (flags & MD_CONTEXT_ARM64_OLD) {
            /* Old ARM64 — context_flags is uint64_t with 0x80000000 set */
            DLOG("architecture: ARM64 (old format, MD_CONTEXT_ARM64_OLD)\n");
            return 1;
        }
        if (flags & MD_CONTEXT_ARM64) {
            DLOG("architecture: ARM64 (from context_flags)\n");
            return 1;
        }
        if (flags & MD_CONTEXT_ARM) {
            DLOG("architecture: ARM32 (from context_flags)\n");
            return 0;
        }

        const char* arch_name = "unknown";
        if      (flags & MD_CONTEXT_AMD64) arch_name = "AMD64";
        else if (flags & MD_CONTEXT_X86)   arch_name = "x86";
        else if (flags & MD_CONTEXT_MIPS64) arch_name = "MIPS64";
        else if (flags & MD_CONTEXT_MIPS)  arch_name = "MIPS32";
        DLOG("context_flags 0x%08x does not match known arch bits (%s)\n",
             flags, arch_name);
    }

    /* ---- 3. context data_size as last resort ---- */
    DLOG("falling back to context size %u\n", ctx_data_size);
    if (ctx_data_size == sizeof(MDRawContextARM64) ||
        ctx_data_size == sizeof(MDRawContextARM64_Old)) {
        DLOG("architecture: ARM64 (from context size %u)\n", ctx_data_size);
        return 1;
    }
    if (ctx_data_size == sizeof(MDRawContextARM)) {
        DLOG("architecture: ARM32 (from context size %u)\n", ctx_data_size);
        return 0;
    }

    fprintf(stderr,
            "warning: cannot determine architecture "
            "(ctx_size=%u, flags unclear) — assuming ARM32\n",
            ctx_data_size);
    return 0;
}

/* =========================================================================
 * thread_context_extract  (tasks 6.2–6.5)
 * ========================================================================= */
int thread_context_extract(const MdMap*      md,
                            const StreamIndex* idx,
                            CrashContext*     ctx) {
    memset(ctx, 0, sizeof(*ctx));

    /* ------------------------------------------------------------------
     * Step 1 — Exception stream (task 6.2)
     * ------------------------------------------------------------------ */
    uint32_t ex_rva, ex_sz;
    if (!stream_find(idx, SIDX_EXCEPTION, &ex_rva, &ex_sz)) {
        fprintf(stderr, "thread_extract: no exception stream\n");
        return MD_ERR_PARSE;
    }

    const uint8_t* ex_base = md_ptr(md, ex_rva, sizeof(MDRawExceptionStream));
    if (!ex_base) {
        fprintf(stderr, "thread_extract: exception stream out of bounds\n");
        return MD_ERR_PARSE;
    }

    const MDRawExceptionStream* es =
        reinterpret_cast<const MDRawExceptionStream*>(ex_base);

    ctx->thread_id     = le32toh(es->thread_id);
    ctx->signal_number = le32toh(es->exception_record.exception_code);
    ctx->signal_code   = le32toh(es->exception_record.exception_flags);

    DLOG("exception: thread_id=%u signal=%u code=%u\n",
         ctx->thread_id, ctx->signal_number, ctx->signal_code);

    /* The thread_context inside the exception stream */
    uint32_t exc_ctx_rva  = le32toh(es->thread_context.rva);
    uint32_t exc_ctx_size = le32toh(es->thread_context.data_size);
    /* exc_ctx_size is passed to detect_arch for the size-based fallback */

    DLOG("thread_context: rva=0x%x size=%u\n", exc_ctx_rva, exc_ctx_size);

    /* ------------------------------------------------------------------
     * Step 2 — Determine architecture and extract CPU registers (task 6.3)
     * ------------------------------------------------------------------ */
    ctx->is_arm64 = (detect_arch(md, idx, exc_ctx_rva, exc_ctx_size) == 1);

    int rc;
    if (ctx->is_arm64) {
        rc = extract_regs_arm64(md, exc_ctx_rva,
                                 &ctx->pc, &ctx->sp, &ctx->lr);
    } else {
        rc = extract_regs_arm32(md, exc_ctx_rva,
                                 &ctx->pc, &ctx->sp, &ctx->lr);
    }
    if (rc != MD_OK) return rc;

    DLOG("registers: PC=0x%llx SP=0x%llx LR=0x%llx\n",
         (unsigned long long)ctx->pc,
         (unsigned long long)ctx->sp,
         (unsigned long long)ctx->lr);

    /* ------------------------------------------------------------------
     * Step 3 — Find matching thread in thread list (task 6.5)
     * ------------------------------------------------------------------ */
    uint32_t tl_rva, tl_sz;
    if (!stream_find(idx, SIDX_THREAD_LIST, &tl_rva, &tl_sz)) {
        /* No thread list — stack walk is impossible, but context is valid. */
        return MD_OK;
    }

    const uint8_t* tl_base = md_ptr(md, tl_rva, tl_sz);
    if (!tl_base || tl_sz < sizeof(MDRawThreadList)) {
        return MD_OK;  /* can still fingerprint with just PC */
    }

    const MDRawThreadList* tl =
        reinterpret_cast<const MDRawThreadList*>(tl_base);
    uint32_t n = le32toh(tl->number_of_threads);

    for (uint32_t i = 0; i < n; ++i) {
        uint32_t entry_off = (uint32_t)sizeof(MDRawThreadList)
                           + i * (uint32_t)sizeof(MDRawThread);
        const uint8_t* tp = md_ptr(md,
            tl_rva + entry_off, sizeof(MDRawThread));
        if (!tp) break;

        const MDRawThread* t =
            reinterpret_cast<const MDRawThread*>(tp);

        if (le32toh(t->thread_id) != ctx->thread_id) continue;

        ctx->stack_start     = le64toh(t->stack.start_of_memory_range);
        ctx->stack_rva       = le32toh(t->stack.memory.rva);
        ctx->stack_data_size = le32toh(t->stack.memory.data_size);
        DLOG("stack: start=0x%llx rva=0x%x size=%u\n",
             (unsigned long long)ctx->stack_start,
             ctx->stack_rva, ctx->stack_data_size);
        break;
    }

    return MD_OK;
}
