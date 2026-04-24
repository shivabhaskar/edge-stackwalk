#ifndef BREAKPAD_TYPES_H
#define BREAKPAD_TYPES_H

/*
 * breakpad_types.h
 *
 * Minimal, self-contained definitions of Google Breakpad minidump structures
 * required to parse ARM32/ARM64 Linux crash dumps without symbol files.
 *
 * Field names and layouts match the Breakpad reference implementation
 * (src/google_breakpad/common/minidump_format.h and the cpu-specific headers).
 * Structs that contain uint64_t fields after uint32_t fields use
 * __attribute__((packed)) so that sizeof() matches the on-disk wire format
 * on all target platforms (x86-64 host, ARM32, ARM64).  All field access
 * goes through the read_leN/leNtoh helpers, so unaligned access on strict-
 * alignment CPUs is not a concern.
 *
 * Tasks 1.3, 2.1 to 2.8.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>   /* memcpy */

/* -------------------------------------------------------------------------
 * Endianness helpers (task 2.7)
 * Minidump files are always little-endian.
 *   - On LE hosts (default ARM): macros are no-ops.
 *   - On BE (ARMEB): macros perform byte-swaps.
 * -------------------------------------------------------------------------*/
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#  define le16toh(x) __builtin_bswap16((uint16_t)(x))
#  define le32toh(x) __builtin_bswap32((uint32_t)(x))
#  define le64toh(x) __builtin_bswap64((uint64_t)(x))
#else
#  define le16toh(x) ((uint16_t)(x))
#  define le32toh(x) ((uint32_t)(x))
#  define le64toh(x) ((uint64_t)(x))
#endif

/*
 * Safe unaligned LE reads.
 * Use these for any field whose address may not be naturally aligned (e.g.,
 * fields after a variable-length string on ARMv7 where strict alignment is
 * required).
 */
static inline uint16_t read_le16(const uint8_t* p) {
    uint16_t v; memcpy(&v, p, 2); return le16toh(v);
}
static inline uint32_t read_le32(const uint8_t* p) {
    uint32_t v; memcpy(&v, p, 4); return le32toh(v);
}
static inline uint64_t read_le64(const uint8_t* p) {
    uint64_t v; memcpy(&v, p, 8); return le64toh(v);
}

/* -------------------------------------------------------------------------
 * Primitive types
 * -------------------------------------------------------------------------*/

typedef uint32_t MDRVA;  /* 32-bit offset from start of file */

/*
 * 128-bit value — used in ARM64 float save area.
 * Matches Breakpad's uint128_struct (two 64-bit halves).
 */
typedef struct {
    uint64_t high;
    uint64_t low;
} uint128_struct;

/* -------------------------------------------------------------------------
 * GUID (16 bytes)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
} MDGUID;

/* -------------------------------------------------------------------------
 * Location descriptor — (data_size, rva) pair used throughout (8 bytes)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t data_size;
    MDRVA    rva;
} MDLocationDescriptor;   /* MINIDUMP_LOCATION_DESCRIPTOR */

/* -------------------------------------------------------------------------
 * Memory descriptor — base address + location of dumped bytes (16 bytes)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint64_t             start_of_memory_range;
    MDLocationDescriptor memory;
} MDMemoryDescriptor;

/* -------------------------------------------------------------------------
 * Header — at file offset 0 (24 bytes)
 * -------------------------------------------------------------------------*/
typedef struct __attribute__((packed)) {
    uint32_t signature;             /* MD_HEADER_SIGNATURE = 0x504d444d */
    uint32_t version;
    uint32_t stream_count;
    MDRVA    stream_directory_rva;
    uint32_t checksum;
    uint32_t time_date_stamp;
    uint64_t flags;
} MDRawHeader;   /* MINIDUMP_HEADER — 32 bytes */

/* Notes: MDRawHeader is 32 bytes (not 24) because flags is a uint64_t.
 * The on-disk layout: 6×uint32_t (24 bytes), then uint64_t at offset 24. */

#define MD_HEADER_SIGNATURE 0x504d444du  /* 'PMDM' LE */

/* -------------------------------------------------------------------------
 * Directory entry — 12 bytes each; stream_count of these follow the header
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t             stream_type;
    MDLocationDescriptor location;
} MDRawDirectory;   /* MINIDUMP_DIRECTORY — 12 bytes */

/* Stream type values we use (from MDStreamType enum) */
#define MD_THREAD_LIST_STREAM       3u
#define MD_MODULE_LIST_STREAM       4u
#define MD_EXCEPTION_STREAM         6u
#define MD_SYSTEM_INFO_STREAM       7u
#define MD_MEMORY_INFO_LIST_STREAM  16u

/* -------------------------------------------------------------------------
 * System info — processor_architecture values (MDCPUArchitecture enum)
 * -------------------------------------------------------------------------*/
#define MD_CPU_ARCHITECTURE_X86          0u
#define MD_CPU_ARCHITECTURE_ARM          5u
#define MD_CPU_ARCHITECTURE_AMD64        9u
#define MD_CPU_ARCHITECTURE_ARM64        12u    /* standard Breakpad/Linux */
#define MD_CPU_ARCHITECTURE_ARM64_OLD    0x8003u /* older Breakpad Linux dumps */
#define MD_CPU_ARCHITECTURE_UNKNOWN      0xffffu

/* Minimal SystemInfo header — only processor_architecture is needed */
typedef struct {
    uint16_t processor_architecture;
    /* remaining fields not used by this tool */
} MDRawSystemInfo;

/* -------------------------------------------------------------------------
 * VS_FIXEDFILEINFO — embedded in MDRawModule (52 bytes)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t signature;
    uint32_t struct_version;
    uint32_t file_version_hi;
    uint32_t file_version_lo;
    uint32_t product_version_hi;
    uint32_t product_version_lo;
    uint32_t file_flags_mask;
    uint32_t file_flags;
    uint32_t file_os;
    uint32_t file_type;
    uint32_t file_subtype;
    uint32_t file_date_hi;
    uint32_t file_date_lo;
} MDVSFixedFileInfo;   /* 52 bytes */

/* -------------------------------------------------------------------------
 * Module entry — MD_MODULE_SIZE = 108 bytes
 * Note: the struct tail (reserved0/reserved1) is defined as 4×uint32 to
 * avoid alignment padding on 64-bit platforms — matching Breakpad exactly.
 * -------------------------------------------------------------------------*/
typedef struct __attribute__((packed)) {
    uint64_t             base_of_image;
    uint32_t             size_of_image;
    uint32_t             checksum;
    uint32_t             time_date_stamp;
    MDRVA                module_name_rva;   /* MDString (UTF-16LE) */
    MDVSFixedFileInfo    version_info;      /* 52 bytes */
    MDLocationDescriptor cv_record;         /* CodeView record loc */
    MDLocationDescriptor misc_record;       /* Legacy debug record loc */
    uint32_t             reserved0[2];
    uint32_t             reserved1[2];
} MDRawModule;   /* 108 bytes — use MD_MODULE_SIZE, not sizeof, for tail-padding portability */

#define MD_MODULE_SIZE 108u

/* CodeView PDB 7.0 record; cv_record points at this in the file */
#define MD_CVINFOPDB70_SIGNATURE 0x53445352u  /* 'SDSR' = 'RSDS' LE */

typedef struct {
    uint32_t cv_signature;  /* MD_CVINFOPDB70_SIGNATURE */
    MDGUID   signature;     /* 16-byte GUID */
    uint32_t age;
    /* uint8_t pdb_file_name[] follows — variable length, 0-terminated */
} MDCVInfoPDB70_Base;   /* 24 bytes minimum */

/* ELF build-id record */
#define MD_CVINFOELF_SIGNATURE 0x4270454cu  /* 'BpEL' */

typedef struct {
    uint32_t cv_signature;  /* MD_CVINFOELF_SIGNATURE */
    /* uint8_t build_id[] follows — variable length (usually 20-byte SHA-1) */
} MDCVInfoELF_Base;   /* 4 bytes minimum */

/* Module list header — followed immediately by MDRawModule entries */
typedef struct {
    uint32_t number_of_modules;
} MDRawModuleList;

/* UTF-16LE string header — followed by (length) bytes of UTF-16 data */
typedef struct {
    uint32_t length;   /* byte length of UTF-16 data, NOT including null */
} MDString;

/* -------------------------------------------------------------------------
 * Thread + thread list
 * -------------------------------------------------------------------------*/
typedef struct __attribute__((packed)) {
    uint32_t             thread_id;
    uint32_t             suspend_count;
    uint32_t             priority_class;
    uint32_t             priority;
    uint64_t             teb;
    MDMemoryDescriptor   stack;
    MDLocationDescriptor thread_context;
} MDRawThread;   /* 48 bytes */

typedef struct {
    uint32_t number_of_threads;
    /* MDRawThread threads[] follows */
} MDRawThreadList;

/* -------------------------------------------------------------------------
 * Exception stream
 * -------------------------------------------------------------------------*/
#define MD_EXCEPTION_MAXIMUM_PARAMETERS 15u

typedef struct __attribute__((packed)) {
    uint32_t exception_code;     /* Linux: signal number */
    uint32_t exception_flags;    /* Linux: signal code  */
    uint64_t exception_record;
    uint64_t exception_address;
    uint32_t number_parameters;
    uint32_t __align;
    uint64_t exception_information[MD_EXCEPTION_MAXIMUM_PARAMETERS];
} MDException;   /* 152 bytes */

typedef struct __attribute__((packed)) {
    uint32_t             thread_id;
    uint32_t             __align;
    MDException          exception_record;
    MDLocationDescriptor thread_context;
} MDRawExceptionStream;   /* 168 bytes */

/* -------------------------------------------------------------------------
 * ARM32 context
 * Layout based on MDRawContextARM in minidump_cpu_arm.h:
 *   uint32_t context_flags
 *   uint32_t iregs[16]         <- iregs[13]=SP, [14]=LR, [15]=PC
 *   uint32_t cpsr
 *   MDFloatingSaveAreaARM float_save
 * MDFloatingSaveAreaARM = uint64_t fpscr + uint64_t regs[32] + uint32_t extra[8]
 *   = 8 + 256 + 32 = 296 bytes
 * Total: 4 + 64 + 4 + 296 = 368 bytes
 * -------------------------------------------------------------------------*/
/* Context flags for architectures we support */
#define MD_CONTEXT_ARM               0x40000000u
#define MD_CONTEXT_ARM_CPU_MASK      0xffffff00u
/* ARM64 old format (Breakpad-defined): context_flags is uint64_t; same register
 * offsets as new ARM64 — PC/SP/LR sit at byte offsets 264/256/248. */
#define MD_CONTEXT_ARM64_OLD         0x80000000u

/* Context flags for unsupported architectures (used for better error messages) */
#define MD_CONTEXT_X86               0x00010000u
#define MD_CONTEXT_AMD64             0x00100000u
#define MD_CONTEXT_MIPS              0x00040000u
#define MD_CONTEXT_MIPS64            0x00080000u

/* iregs[] indices */
#define MD_CONTEXT_ARM_REG_SP  13
#define MD_CONTEXT_ARM_REG_LR  14
#define MD_CONTEXT_ARM_REG_PC  15

typedef struct {
    uint64_t fpscr;
    uint64_t regs[32];   /* d0..d31 */
    uint32_t extra[8];
} MDFloatingSaveAreaARM;   /* 296 bytes */

typedef struct {
    uint32_t              context_flags;
    uint32_t              iregs[16];     /* r0..r15 */
    uint32_t              cpsr;
    MDFloatingSaveAreaARM float_save;
} MDRawContextARM;   /* 368 bytes */

/* -------------------------------------------------------------------------
 * ARM64 context
 * Layout based on MDRawContextARM64 in minidump_cpu_arm64.h:
 *   uint32_t context_flags
 *   uint32_t cpsr
 *   uint64_t iregs[33]        <- [29]=FP [30]=LR [31]=SP [32]=PC
 *   MDFloatingSaveAreaARM64 float_save
 *   uint32_t bcr[8]
 *   uint64_t bvr[8]
 *   uint32_t wcr[2]
 *   uint64_t wvr[2]
 * MDFloatingSaveAreaARM64 = uint128_struct regs[32] + uint32_t fpcr + fpsr
 *   = 512 + 8 = 520 bytes
 * Total: 4+4 + 264 + 520 + 32+64+8+16 = 912 bytes
 * -------------------------------------------------------------------------*/
#define MD_CONTEXT_ARM64           0x00400000u

/* Old ARM64 format used by earlier Breakpad/Linux crash reporters.
 * context_flags is uint64_t (not uint32_t) and starts with 0x80000000. */
#define MD_CONTEXT_ARM64_OLD       0x80000000u

/* iregs[] indices — same for both old and new ARM64 */
#define MD_CONTEXT_ARM64_REG_FP  29
#define MD_CONTEXT_ARM64_REG_LR  30
#define MD_CONTEXT_ARM64_REG_SP  31
#define MD_CONTEXT_ARM64_REG_PC  32

typedef struct {
    uint128_struct regs[32];   /* v0..v31, 128 bits each = 512 bytes */
    uint32_t       fpcr;
    uint32_t       fpsr;
} MDFloatingSaveAreaARM64;   /* 520 bytes */

typedef struct {
    uint32_t               context_flags;
    uint32_t               cpsr;
    uint64_t               iregs[33];    /* x0..x30, sp, pc */
    MDFloatingSaveAreaARM64 float_save;
    uint32_t               bcr[8];
    uint64_t               bvr[8];
    uint32_t               wcr[2];
    uint64_t               wvr[2];
} MDRawContextARM64;   /* 912 bytes */

/* -------------------------------------------------------------------------
 * Old ARM64 context — context_flags is uint64_t, layout is #pragma pack(4).
 * Produced by older Breakpad Linux crash reporters.
 * key sizes: 8 + 33*8 + 4 + (32*16 + 8) = 8+264+4+520 = 796 bytes
 *
 * IMPORTANT: despite the different flags/cpsr layout, x0-x32 registers
 * start at the same byte offset (8) as in MDRawContextARM64, so the same
 * extract_regs_arm64 function works for both formats.
 * -------------------------------------------------------------------------*/
#pragma pack(push, 4)
typedef struct {
    uint64_t               context_flags; /* uint64_t, unlike the new format */
    uint64_t               iregs[33];     /* x0..x30, sp(x31), pc(x32) */
    uint32_t               cpsr;
    /* MDFloatingSaveAreaARM64_Old: 32x128-bit regs + fpsr + fpcr = 520 bytes */
    uint8_t                float_save[520];
} MDRawContextARM64_Old;   /* 796 bytes */
#pragma pack(pop)

/* -------------------------------------------------------------------------
 * Memory info list (for executable range detection)
 * -------------------------------------------------------------------------*/
typedef struct {
    uint32_t size_of_header;
    uint32_t size_of_entry;
    uint64_t number_of_entries;
} MDRawMemoryInfoList;   /* 16 bytes */

typedef struct {
    uint64_t base_address;
    uint64_t allocation_base;
    uint32_t allocation_protection;
    uint32_t __alignment1;
    uint64_t region_size;
    uint32_t state;
    uint32_t protection;   /* MDMemoryProtection flags below */
    uint32_t type;
    uint32_t __alignment2;
} MDRawMemoryInfo;   /* 48 bytes */

/* Protection flags (Windows PAGE_ constants, stored as-is by Breakpad) */
#define MD_MEMORY_PROTECT_EXECUTE            0x10u
#define MD_MEMORY_PROTECT_EXECUTE_READ       0x20u
#define MD_MEMORY_PROTECT_EXECUTE_READWRITE  0x40u
#define MD_MEMORY_PROTECT_EXECUTE_WRITECOPY  0x80u

/* -------------------------------------------------------------------------
 * Static size assertions (task 2.8)
 * These verify our definitions match the Breakpad reference layout.
 * -------------------------------------------------------------------------*/
static_assert(sizeof(MDGUID)                ==  16, "MDGUID");
static_assert(sizeof(MDLocationDescriptor)  ==   8, "MDLocationDescriptor");
static_assert(sizeof(MDMemoryDescriptor)    ==  16, "MDMemoryDescriptor");
static_assert(sizeof(MDRawHeader)           ==  32, "MDRawHeader");
static_assert(sizeof(MDRawDirectory)        ==  12, "MDRawDirectory");
static_assert(sizeof(MDVSFixedFileInfo)     ==  52, "MDVSFixedFileInfo");
static_assert(sizeof(MDRawModule)           == 108, "MDRawModule — MD_MODULE_SIZE");
static_assert(sizeof(MDRawThread)           ==  48, "MDRawThread");
static_assert(sizeof(MDException)           == 152, "MDException");
static_assert(sizeof(MDRawExceptionStream)  == 168, "MDRawExceptionStream");
static_assert(sizeof(MDFloatingSaveAreaARM) == 296, "MDFloatingSaveAreaARM");
static_assert(sizeof(MDRawContextARM)       == 368, "MDRawContextARM");
static_assert(sizeof(MDFloatingSaveAreaARM64)== 520,"MDFloatingSaveAreaARM64");
static_assert(sizeof(MDRawContextARM64)     == 912, "MDRawContextARM64");
static_assert(sizeof(MDRawMemoryInfoList)   ==  16, "MDRawMemoryInfoList");
static_assert(sizeof(MDRawMemoryInfo)       ==  48, "MDRawMemoryInfo");
static_assert(sizeof(MDCVInfoPDB70_Base)    ==  24, "MDCVInfoPDB70_Base");

#endif /* BREAKPAD_TYPES_H */
