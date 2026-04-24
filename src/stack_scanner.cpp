/*
 * stack_scanner.cpp
 *
 * Tasks 7.2–7.3 implementation — heuristic stack scanner with BL back-look.
 */

#include "stack_scanner.h"
#include "breakpad_types.h"
#include "minidump_map.h"
#include "log.h"

#include <string.h>
#include <fcntl.h>
#include <unistd.h>

/* =========================================================================
 * Minimal ELF structures for BL back-look (task 7.3)
 * Only fields we actually use are present.
 * =========================================================================*/
#define ELF_PT_LOAD  1u
#define ELF_CLASS_32 1u
#define ELF_CLASS_64 2u

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint32_t e_entry;
    uint32_t e_phoff;
    uint32_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
} Elf32Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_offset;
    uint32_t p_vaddr;
    uint32_t p_paddr;
    uint32_t p_filesz;
    uint32_t p_memsz;
    uint32_t p_flags;
    uint32_t p_align;
} Elf32Phdr;

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
} Elf64Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64Phdr;

/*
 * elf_va_to_foffset — map an ELF virtual address to a file byte offset.
 *
 * Handles 32-bit and 64-bit ELFs.  The va is relative to the ELF load
 * base (p_vaddr of the first PT_LOAD segment), i.e.:
 *   elf_va = process_va - module_base + elf_load_base
 * where elf_load_base is the minimum p_vaddr among PT_LOAD segments.
 *
 * Returns the file offset, or -1 if the address is not mapped or on error.
 */
static long elf_va_to_foffset(int fd, uint64_t elf_va) {
    static const uint8_t ELFMAG4[4] = {0x7f, 'E', 'L', 'F'};
    uint8_t ident[16];
    if (pread(fd, ident, 16, 0) != 16) return -1;
    if (memcmp(ident, ELFMAG4, 4) != 0) return -1;

    if (ident[4] == ELF_CLASS_64) {
        Elf64Ehdr eh;
        if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return -1;
        uint64_t phoff = read_le64(reinterpret_cast<const uint8_t*>(&eh.e_phoff));
        uint16_t phnum = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phnum));
        uint16_t phsz  = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phentsize));
        for (uint16_t i = 0; i < phnum; ++i) {
            Elf64Phdr ph;
            if (pread(fd, &ph, sizeof(ph), (off_t)(phoff + (uint64_t)i * phsz))
                    != (ssize_t)sizeof(ph)) continue;
            if (read_le32(reinterpret_cast<const uint8_t*>(&ph.p_type)) != ELF_PT_LOAD) continue;
            uint64_t vaddr  = read_le64(reinterpret_cast<const uint8_t*>(&ph.p_vaddr));
            uint64_t filesz = read_le64(reinterpret_cast<const uint8_t*>(&ph.p_filesz));
            uint64_t offset = read_le64(reinterpret_cast<const uint8_t*>(&ph.p_offset));
            if (elf_va >= vaddr && elf_va < vaddr + filesz)
                return (long)(offset + (elf_va - vaddr));
        }
    } else if (ident[4] == ELF_CLASS_32) {
        Elf32Ehdr eh;
        if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return -1;
        uint32_t phoff = read_le32(reinterpret_cast<const uint8_t*>(&eh.e_phoff));
        uint16_t phnum = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phnum));
        uint16_t phsz  = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phentsize));
        for (uint16_t i = 0; i < phnum; ++i) {
            Elf32Phdr ph;
            if (pread(fd, &ph, sizeof(ph), (off_t)(phoff + (uint32_t)i * phsz))
                    != (ssize_t)sizeof(ph)) continue;
            if (read_le32(reinterpret_cast<const uint8_t*>(&ph.p_type)) != ELF_PT_LOAD) continue;
            uint32_t vaddr  = read_le32(reinterpret_cast<const uint8_t*>(&ph.p_vaddr));
            uint32_t filesz = read_le32(reinterpret_cast<const uint8_t*>(&ph.p_filesz));
            uint32_t offset = read_le32(reinterpret_cast<const uint8_t*>(&ph.p_offset));
            uint32_t va32   = (uint32_t)elf_va;
            if (va32 >= vaddr && va32 < vaddr + filesz)
                return (long)(offset + (va32 - vaddr));
        }
    }
    return -1;
}

/*
 * elf_load_base — return the minimum p_vaddr among PT_LOAD segments.
 *
 * For PIE (ET_DYN) binaries this is typically 0.
 * For position-dependent EXEC binaries it is the fixed load address.
 */
static uint64_t elf_load_base(int fd) {
    uint8_t ident[16];
    if (pread(fd, ident, 16, 0) != 16) return 0;
    uint64_t min_vaddr = UINT64_MAX;

    if (ident[4] == ELF_CLASS_64) {
        Elf64Ehdr eh;
        if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return 0;
        uint64_t phoff = read_le64(reinterpret_cast<const uint8_t*>(&eh.e_phoff));
        uint16_t phnum = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phnum));
        uint16_t phsz  = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phentsize));
        for (uint16_t i = 0; i < phnum; ++i) {
            Elf64Phdr ph;
            if (pread(fd, &ph, sizeof(ph), (off_t)(phoff + (uint64_t)i * phsz))
                    != (ssize_t)sizeof(ph)) continue;
            if (read_le32(reinterpret_cast<const uint8_t*>(&ph.p_type)) != ELF_PT_LOAD) continue;
            uint64_t v = read_le64(reinterpret_cast<const uint8_t*>(&ph.p_vaddr));
            if (v < min_vaddr) min_vaddr = v;
        }
    } else if (ident[4] == ELF_CLASS_32) {
        Elf32Ehdr eh;
        if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return 0;
        uint32_t phoff = read_le32(reinterpret_cast<const uint8_t*>(&eh.e_phoff));
        uint16_t phnum = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phnum));
        uint16_t phsz  = read_le16(reinterpret_cast<const uint8_t*>(&eh.e_phentsize));
        for (uint16_t i = 0; i < phnum; ++i) {
            Elf32Phdr ph;
            if (pread(fd, &ph, sizeof(ph), (off_t)(phoff + (uint32_t)i * phsz))
                    != (ssize_t)sizeof(ph)) continue;
            if (read_le32(reinterpret_cast<const uint8_t*>(&ph.p_type)) != ELF_PT_LOAD) continue;
            uint32_t v = read_le32(reinterpret_cast<const uint8_t*>(&ph.p_vaddr));
            if ((uint64_t)v < min_vaddr) min_vaddr = (uint64_t)v;
        }
    }
    return (min_vaddr == UINT64_MAX) ? 0 : min_vaddr;
}

/*
 * fd_cache_t — per-module open file descriptors for BL back-look.
 * Indexed by module array position.  -1 = not opened, -2 = open failed.
 */
struct FdCache {
    int fds[MAX_MODULES];
    uint64_t load_base[MAX_MODULES];  /* ELF load base per module */
};

static void fd_cache_init(FdCache* c) {
    for (int i = 0; i < MAX_MODULES; ++i) { c->fds[i] = -1; c->load_base[i] = 0; }
}

static void fd_cache_close(FdCache* c) {
    for (int i = 0; i < MAX_MODULES; ++i) {
        if (c->fds[i] >= 0) { close(c->fds[i]); c->fds[i] = -1; }
    }
}

static int fd_cache_get(FdCache* c, const ModuleMap* mm, const ModuleEntry* mod) {
    int idx = (int)(mod - mm->entries);
    if (idx < 0 || idx >= MAX_MODULES) return -1;
    if (c->fds[idx] == -2) return -1;  /* previously failed */
    if (c->fds[idx] >= 0)  return c->fds[idx];
    if (mod->path[0] == '\0') { c->fds[idx] = -2; return -1; }
    int fd = open(mod->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { c->fds[idx] = -2; return -1; }
    c->fds[idx] = fd;
    c->load_base[idx] = elf_load_base(fd);
    return fd;
}

/*
 * is_preceded_by_bl — check whether the 4 bytes immediately before
 * raw_return_addr (the unadjusted stack word) encode a BL/BLX instruction.
 *
 * raw_return_addr: the raw stack word (NOT adjusted by -2/-4)
 * mod:             the module the candidate falls in
 * is_arm64:        true = AArch64, false = ARM32/Thumb
 *
 * Returns true if the check passes OR cannot be performed (no binary).
 * Returns false only when the binary IS accessible and the instruction
 * is definitively NOT a BL/BLX — i.e. a solid false-positive signal.
 */
static bool is_preceded_by_bl(FdCache* fc, const ModuleMap* mm,
                               const ModuleEntry* mod,
                               uint64_t raw_return_addr,
                               bool is_arm64) {
    if (!mod) return true;

    int fd = fd_cache_get(fc, mm, mod);
    if (fd < 0) return true;  /* binary not accessible — bypass */

    int idx = (int)(mod - mm->entries);

    if (is_arm64) {
        /* AArch64: all instructions are exactly 4 bytes wide.
         * The call instruction always sits at raw_return_addr - 4.
         *   BL   direct:   (insn & 0xFC000000) == 0x94000000
         *   BLR  indirect: (insn & 0xFFFFFC1F) == 0xD63F0000  (any Rn)
         *   BLRAA/BLRAB (PAC-auth): also present on ARMv8.3+ devices */
        if (raw_return_addr < mod->base + 4) return true;
        uint64_t insn_proc_va = raw_return_addr - 4;
        uint64_t elf_va = insn_proc_va - mod->base + fc->load_base[idx];
        long foff = elf_va_to_foffset(fd, elf_va);
        if (foff < 0) return true;  /* VA not in file — bypass */
        uint8_t b[4];
        if (pread(fd, b, 4, (off_t)foff) != 4) return true;
        uint32_t insn = read_le32(b);
        bool ok = ((insn & 0xFC000000u) == 0x94000000u) ||  /* BL  imm26 */
                  ((insn & 0xFFFFFC1Fu) == 0xD63F0000u) ||  /* BLR Xn   */
                  ((insn & 0xFEFFF800u) == 0xD63F0800u);    /* BLRAA/BLRAB */
        DLOG("    BL-check (ARM64) addr=0x%llx insn=0x%08x %s\n",
             (unsigned long long)insn_proc_va, insn, ok ? "PASS" : "FAIL");
        return ok;
    } else {
        /* ARM32 / Thumb */
        bool thumb_ret = (raw_return_addr & 1u);
        uint64_t ra = raw_return_addr & ~(uint64_t)1u;  /* strip Thumb bit */

        if (thumb_ret) {
            /* Thumb-2 BL is 4 bytes: halfword at ra-4, halfword at ra-2 */
            if (ra < mod->base + 4) return true;
            uint64_t h1_proc_va = ra - 4;
            uint64_t elf_va1 = h1_proc_va - mod->base + fc->load_base[idx];
            long foff = elf_va_to_foffset(fd, elf_va1);
            if (foff < 0) return true;
            uint8_t b[4];
            if (pread(fd, b, 4, foff) != 4) return true;
            uint16_t h1 = read_le16(b);
            uint16_t h2 = read_le16(b + 2);
            /* Thumb-2 BL:  T1 = (h1 & 0xF800)==0xF000, (h2 & 0xD000)==0xD000
               Thumb-2 BLX: T2 = (h1 & 0xF800)==0xF000, (h2 & 0xD001)==0xC000 */
            bool ok = ((h1 & 0xF800u) == 0xF000u) &&
                      (((h2 & 0xD000u) == 0xD000u) || ((h2 & 0xD001u) == 0xC000u));
            DLOG("    BL-check (Thumb) addr=0x%llx h1=0x%04x h2=0x%04x %s\n",
                 (unsigned long long)h1_proc_va, h1, h2, ok ? "PASS" : "FAIL");
            return ok;
        } else {
            /* ARM32 ARM-mode calls:
             *   BL  (any condition):  cond 101 1 imm24  — bits 27:24 = 1011
             *      mask: (insn & 0x0F000000) == 0x0B000000
             *      (previous mask 0xFF000000==0xEB000000 only caught AL=0xE)
             *   BLX imm (unconditional): 1111 101 H imm24 — 0xFA/0xFB____
             *      mask: (insn & 0xFE000000) == 0xFA000000
             *   BLX Rm (register indirect, interworking / function pointer):
             *      cond 00010010 SBO SBO SBO 0011 Rm
             *      mask: (insn & 0x0FF000F0) == 0x01200030 */
            if (ra < mod->base + 4) return true;
            uint64_t insn_va = ra - 4;
            uint64_t elf_va = insn_va - mod->base + fc->load_base[idx];
            long foff = elf_va_to_foffset(fd, elf_va);
            if (foff < 0) return true;
            uint8_t b[4];
            if (pread(fd, b, 4, foff) != 4) return true;
            uint32_t insn = read_le32(b);
            bool ok = ((insn & 0x0F000000u) == 0x0B000000u) ||  /* BL (any cond) */
                      ((insn & 0xFE000000u) == 0xFA000000u) ||  /* BLX imm      */
                      ((insn & 0x0FF000F0u) == 0x01200030u);    /* BLX Rm       */
            DLOG("    BL-check (ARM32) addr=0x%llx insn=0x%08x %s\n",
                 (unsigned long long)insn_va, insn, ok ? "PASS" : "FAIL");
            return ok;
        }
    }
}

/* =========================================================================
 * scan_stack  (tasks 7.2–7.3)
 * ========================================================================= */
void scan_stack(const MdMap*       md,
                const CrashContext* ctx,
                const ModuleMap*   mm,
                const MemInfoList* minfo,
                FrameEntry         frames[MAX_FRAMES],
                int*               nframes_out,
                bool               call_check) {
    *nframes_out = 0;

    /* Open file descriptors for BL back-look (task 7.3).
     * Lazily opened; all closed before return. */
    FdCache fdc;
    fd_cache_init(&fdc);
    /* ------------------------------------------------------------------
     * Frame 0 — the PC from the exception context (always included).
     * ------------------------------------------------------------------ */
    frames[0].addr   = ctx->pc;
    frames[0].module = module_map_find(mm, ctx->pc);
    *nframes_out     = 1;
    DLOG("frame #0: PC=0x%llx  module=%s\n",
         (unsigned long long)ctx->pc,
         frames[0].module ? frames[0].module->name : "<unknown>");

    /* ------------------------------------------------------------------
     * Frame 1 (LR) — the link register holds the return address back to
     * the caller of the crashing frame.  minidump_stackwalk always inserts
     * this as frame 1 when no CFI unwind tables are available.  We adjust
     * it by the same amount as stack candidates (-2 ARM32, -4 ARM64) to
     * point inside the call instruction.
     * ------------------------------------------------------------------ */
    uint64_t lr_candidate = ctx->lr;
    if (lr_candidate != 0) {
        if (ctx->is_arm64) {
            if (lr_candidate >= 4) lr_candidate -= 4; else lr_candidate = 0;
        } else {
            if (lr_candidate >= 2) lr_candidate -= 2; else lr_candidate = 0;
        }
    }
    /* seen_addr[] tracks every frame address accepted so far (including
     * PC and LR).  The stack scan rejects any candidate already present,
     * which prevents the LR value from appearing a second time when the
     * compiler also spills it to the stack. */
    uint64_t seen_addr[MAX_FRAMES];
    seen_addr[0] = ctx->pc;
    int n_seen = 1;

    if (lr_candidate != 0 && lr_candidate != ctx->pc &&
        is_executable(minfo, mm, lr_candidate)) {
        const ModuleEntry* lr_mod = module_map_find(mm, lr_candidate);
        DLOG("frame #1: LR=0x%llx  module=%s\n",
             (unsigned long long)lr_candidate,
             lr_mod ? lr_mod->name : "<unknown>");
        frames[*nframes_out].addr   = lr_candidate;
        frames[*nframes_out].module = lr_mod;
        seen_addr[n_seen++] = lr_candidate;
        (*nframes_out)++;
    }

    /* ------------------------------------------------------------------
     * Stack scan — word-stride walk of the raw stack bytes.
     *
     * Word size depends on architecture:
     *   ARM32 → 4 bytes per word
     *   ARM64 → 8 bytes per word
     * ------------------------------------------------------------------ */
    if (ctx->stack_data_size == 0 || ctx->stack_rva == 0) {
        fd_cache_close(&fdc);
        return;  /* No stack data available */
    }

    const uint32_t word_size = ctx->is_arm64 ? 8u : 4u;

    /* Offset within the stack data block where SP lands.
     * sp must be >= stack_start; if it has unwound past the saved area
     * we start scanning from the beginning. */
    uint64_t sp_offset = 0;
    if (ctx->sp > ctx->stack_start) {
        sp_offset = ctx->sp - ctx->stack_start;
    }
    if (sp_offset + word_size > ctx->stack_data_size) {
        fd_cache_close(&fdc);
        return;  /* SP is outside or at the very end of the captured data */
    }

    /* Align sp_offset down to word boundary */
    sp_offset &= ~(uint64_t)(word_size - 1);

    DLOG("stack scan: sp=0x%llx start=0x%llx data_size=%u word=%u\n",
         (unsigned long long)ctx->sp,
         (unsigned long long)ctx->stack_start,
         ctx->stack_data_size, word_size);
    DLOG("  scanning from stack offset 0x%llx\n", (unsigned long long)sp_offset);

    /* Pointer to the raw stack bytes */
    const uint8_t* stack_data = md_ptr(md, ctx->stack_rva,
                                        ctx->stack_data_size);
    if (!stack_data) { fd_cache_close(&fdc); return; }

    for (uint64_t off = sp_offset;
         off + word_size <= ctx->stack_data_size;
         off += word_size) {

        uint64_t candidate;
        if (ctx->is_arm64) {
            candidate = read_le64(stack_data + off);
        } else {
            candidate = read_le32(stack_data + off);
        }

        if (candidate == 0) continue;

        /* Adjust return address to point inside the call instruction, matching
         * minidump_stackwalk behaviour: subtract 2 for ARM32, 4 for ARM64.
         * The Thumb interworking bit (bit 0) is NOT cleared first — the raw
         * adjusted value is what Breakpad reports and uses for deduplication.  */
        uint64_t raw_candidate = candidate;
        if (ctx->is_arm64) {
            if (candidate < 4) continue;
            candidate -= 4;
        } else {
            if (candidate < 2) continue;
            candidate -= 2;
        }

        /* Full dedup against all previously accepted frames (catches LR
         * appearing again on the stack and any other repeated addresses). */
        bool already_seen = false;
        for (int si = 0; si < n_seen; ++si) {
            if (seen_addr[si] == candidate) { already_seen = true; break; }
        }
        if (already_seen) {
            DLOG("  off=0x%llx raw=0x%llx adj=0x%llx SKIP:dup\n",
                 (unsigned long long)off,
                 (unsigned long long)raw_candidate,
                 (unsigned long long)candidate);
            continue;
        }

        if (!is_executable(minfo, mm, candidate)) {
            DLOG("  off=0x%llx raw=0x%llx adj=0x%llx SKIP:non-exec\n",
                 (unsigned long long)off,
                 (unsigned long long)raw_candidate,
                 (unsigned long long)candidate);
            continue;
        }

        /* BL/BLX back-look (task 7.3): verify that the 4 bytes in the binary
         * immediately before raw_candidate encode a BL/BLX instruction.
         * Skipped entirely when call_check == false (--no-call-check flag).
         * Bypassed per-module when the binary is not accessible on device. */
        const ModuleEntry* mod = module_map_find(mm, candidate);
        if (call_check &&
            !is_preceded_by_bl(&fdc, mm, mod, raw_candidate, ctx->is_arm64)) {
            DLOG("  off=0x%llx raw=0x%llx adj=0x%llx SKIP:no-bl\n",
                 (unsigned long long)off,
                 (unsigned long long)raw_candidate,
                 (unsigned long long)candidate);
            continue;
        }

        DLOG("  off=0x%llx raw=0x%llx adj=0x%llx ACCEPT frame#%d  %s\n",
             (unsigned long long)off,
             (unsigned long long)raw_candidate,
             (unsigned long long)candidate,
             *nframes_out,
             mod ? mod->name : "<unknown>");

        seen_addr[n_seen++] = candidate;
        frames[*nframes_out].addr   = candidate;
        frames[*nframes_out].module = mod;
        (*nframes_out)++;

        if (*nframes_out >= MAX_FRAMES) break;
    }

    fd_cache_close(&fdc);
}
