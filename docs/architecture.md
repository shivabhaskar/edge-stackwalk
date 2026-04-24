# Architecture Reference

Technical internals of `breakpad_stackwalker` — data flow, module structure, algorithms, and minidump format details.

---

## Processing Pipeline

The entire analysis runs as a single linear pass through the minidump file. All state is held in static globals (no heap allocation); each stage hands typed structs to the next.

```mermaid
flowchart LR
    A([CLI\npath + flags]) --> B[md_map_open\nmmap file\nvalidate magic]
    B --> C[stream_index_build\nparse directory\nlocate 5 stream types]
    C --> D[module_map_build\nparse ModuleList\n+ MemoryInfoList]
    D --> E[thread_context_extract\nparse ExceptionStream\ndetect arch\nextract PC/SP/LR]
    E --> F[scan_stack\nheuristic walk\nexecutable filter]
    F --> G[compute_fingerprint\nbuild input string\nhash CRC32 / MurmurHash3]
    G --> H([stdout\nsignal + backtrace\nFINGERPRINT])

    style A fill:#e8f4f8,stroke:#2196f3
    style H fill:#e8f8e8,stroke:#4caf50
```

---

## Module Dependency Graph

```mermaid
graph TD
    main["breakpad_stackwalker.cpp\n(main)"]

    mm["minidump_map\nFile I/O + bounds check"]
    si["stream_index\nDirectory parse + lookup"]
    mod["module_map\nModule registry + range query"]
    te["thread_extract\nContext extract + arch detect"]
    ss["stack_scanner\nHeuristic stack walk"]
    fp["fingerprint\nCRC32 / MurmurHash3"]
    bt["breakpad_types.h\nStruct definitions"]
    log["log.h\nDLOG() macro"]

    main --> mm
    main --> si
    main --> mod
    main --> te
    main --> ss
    main --> fp
    main --> log

    si  --> mm
    si  --> bt
    mod --> si
    mod --> mm
    mod --> bt
    te  --> si
    te  --> mm
    te  --> bt
    ss  --> mod
    ss  --> te
    ss  --> mm
    ss  --> bt
    fp  --> te
    fp  --> ss

    style bt fill:#fff8e1,stroke:#ffc107
    style log fill:#fff8e1,stroke:#ffc107
```

---

## Minidump File Layout

A Breakpad `.dmp` file is a flat binary. All integers are little-endian. The header is always at offset 0; everything else is addressed by 32-bit RVA (relative virtual address = file offset).

```mermaid
block-beta
    columns 1
    block:header["File Header — 32 bytes"]
        h1["Magic: 0x504d444d ('PMDM')"]
        h2["Version (4 B)"]
        h3["Stream Count (4 B)"]
        h4["Directory RVA → offset N (4 B)"]
        h5["Checksum / reserved (8 B)"]
        h6["Timestamp (4 B)"]
    end
    block:dir["Stream Directory — 12 bytes × stream_count"]
        d1["Entry 0: type=3  (ThreadListStream)    | data_size | RVA"]
        d2["Entry 1: type=4  (ModuleListStream)    | data_size | RVA"]
        d3["Entry 2: type=6  (ExceptionStream)     | data_size | RVA"]
        d4["Entry 3: type=7  (SystemInfoStream)    | data_size | RVA"]
        d5["Entry 4: type=19 (MemoryInfoListStream)| data_size | RVA"]
    end
    block:data["Stream Data (variable, scattered through file)"]
        s1["ThreadListStream: thread count + MDRawThread[] + context records + stack bytes"]
        s2["ModuleListStream: module count + MDRawModule[] + CodeView records + UTF-16LE names"]
        s3["ExceptionStream: MDRawExceptionStream → exception_code, exception_flags, thread_context"]
        s4["SystemInfoStream: MDRawSystemInfo → processor_architecture, OS version"]
        s5["MemoryInfoListStream: header + MDRawMemoryInfo[] → base, size, protection flags"]
    end
    header --> dir
    dir --> data
```

### Key Structures

| Structure | Size | Fields of Interest |
|---|---|---|
| `MDRawHeader` | 32 B | `signature`, `version`, `stream_count`, `stream_directory_rva` |
| `MDRawDirectory` | 12 B | `stream_type`, `location.data_size`, `location.rva` |
| `MDRawThread` | 48 B | `thread_id`, `stack.{start_of_memory_range, memory}`, `thread_context` |
| `MDRawModule` | 108 B | `base_of_image`, `size_of_image`, `module_name_rva`, `cv_record` |
| `MDRawContextARM` | 368 B | `context_flags`, `iregs[16]`, `cpsr` |
| `MDRawContextARM64` | 912 B | `context_flags(u32)`, `cpsr(u32)`, `iregs[33]`, float regs, debug regs |
| `MDRawContextARM64_Old` | 796 B | `context_flags(u64)`, `iregs[33]`, `cpsr`, float regs |
| `MDRawMemoryInfo` | 48 B | `base_address`, `region_size`, `protection` |
| `MDRawSystemInfo` | variable | `processor_architecture` (first 2 B) |

> **Note:** `MDRawContextARM64` and `MDRawContextARM64_Old` both place `iregs[]` at byte offset 8 from the start of the context record. PC, SP, and LR appear at identical byte offsets in both formats (264, 256, 248 respectively), so `extract_regs_arm64()` handles both.

---

## Architecture Detection

Architecture is determined by a three-tier priority cascade. The first source that produces a definitive answer wins.

```mermaid
flowchart TD
    A([ctx_rva, ctx_size\nidx / SystemInfo]) --> B{1. SystemInfo stream\nprocessor_architecture\nfound?}

    B -->|0x0005 — MD_CPU_ARCHITECTURE_ARM| ARM32([ARM32])
    B -->|0x000C — MD_CPU_ARCHITECTURE_ARM64| ARM64([ARM64])
    B -->|0x8003 — MD_CPU_ARCHITECTURE_ARM64_OLD| ARM64
    B -->|0x0000 — x86| WX["warn: unsupported x86\nfall through as ARM32"]
    B -->|0x8664 — AMD64| WA["warn: unsupported AMD64\nfall through as ARM32"]
    B -->|other / stream absent| C{2. context_flags\nlow 32 bits\nread 4 bytes at ctx_rva}

    WX --> ARM32
    WA --> ARM32

    C -->|bit 31 set 0x80000000\nMD_CONTEXT_ARM64_OLD| ARM64
    C -->|bit 22 set 0x00400000\nMD_CONTEXT_ARM64| ARM64
    C -->|bit 30 set 0x40000000\nMD_CONTEXT_ARM| ARM32
    C -->|no known bits| D{3. context data_size}

    D -->|912 B — MDRawContextARM64| ARM64
    D -->|796 B — MDRawContextARM64_Old| ARM64
    D -->|368 B — MDRawContextARM| ARM32
    D -->|unknown size| W["warn: cannot determine arch\nassume ARM32"]
    W --> ARM32

    style ARM32 fill:#fff3e0,stroke:#ff9800
    style ARM64 fill:#e8eaf6,stroke:#3f51b5
```

### Register Layout by Architecture

| Register | ARM32 index | ARM64 index | Byte offset in context |
|---|---|---|---|
| PC | `iregs[15]` | `iregs[32]` | ARM32: 68, ARM64: 264 |
| SP | `iregs[13]` | `iregs[31]` | ARM32: 60, ARM64: 256 |
| LR | `iregs[14]` | `iregs[30]` | ARM32: 64, ARM64: 248 |

---

## Stack Scanner

The stack scanner performs a four-stage heuristic walk with no unwind tables. It reads the raw bytes captured from the crashing thread's stack and applies progressively stronger filters to find plausible return addresses.

### Filtering Pipeline

```mermaid
flowchart TD
    A([CrashContext\nPC / SP / LR\nstack bytes\nModuleMap]) --> B0["Frame 0: ctx.pc\nalways included — no filter"]
    B0 --> B1["Frame 1: ctx.lr − N\nLR register = direct caller\nadjust −2 ARM32 / −4 ARM64\ncheck is_executable only"]
    B1 --> C["ptr = SP\nalign to word boundary\n4 B ARM32 / 8 B ARM64"]
    C --> D{ptr &lt; stack_end\nAND frames &lt; 64?}
    D -->|No| Z([Done\nFrameEntry array])
    D -->|Yes| E["word = stack[ptr]\ncandidate = word − 2 ARM32\n           word − 4 ARM64"]
    E --> F1{candidate == 0?}
    F1 -->|Yes| INC[ptr += word_size]
    F1 -->|No| F2{is_executable\ncandidate?}
    F2 -->|No| INC
    F2 -->|Yes| F3{already in\nseen_addr set?}
    F3 -->|Yes| INC
    F3 -->|No| F4{call_check\nenabled?}
    F4 -->|No| ACCEPT
    F4 -->|Yes| BL["BL back-look\nopen ELF binary on disk\nread 4 bytes at word − 4\ncheck BL/BLR/BLX encoding"]
    BL -->|FAIL — not a call insn| INC
    BL -->|PASS or binary absent| ACCEPT["Add to frames[]\nmodule_map_find candidate\nseen_addr insert"]
    ACCEPT --> INC
    INC --> D

    style Z fill:#e8f8e8,stroke:#4caf50
    style A fill:#e8f4f8,stroke:#2196f3
    style BL fill:#fce4ec,stroke:#e91e63
```

### Stage 1 — LR Register (Frame 1)

The link register (LR) always holds the return address back to the direct caller of the crashing function. `minidump_stackwalk` always inserts this as frame 1 when no CFI unwind tables are available. Applied adjustment: `−2` (ARM32) or `−4` (ARM64).

### Stage 2 — Executable Range Check (`is_executable`)

A candidate address is considered executable if **either** condition holds:

1. **MemoryInfoList present**: the `MDRawMemoryInfo` region containing the address has protection `EXECUTE` (0x10), `EXECUTE_READ` (0x20), `EXECUTE_READWRITE` (0x40), or `EXECUTE_WRITECOPY` (0x80).
2. **No MemoryInfoList**: the address falls within `[base, base+size)` of any `ModuleMap` entry.

### Stage 3 — Full Deduplication

A `seen_addr[MAX_FRAMES]` array tracks every address accepted from frame 0 onward. The compiler often spills the LR value to the stack before making further calls — without full dedup, the same address appears twice. Consecutive-only dedup was insufficient.

### Stage 4 — BL/BLX Back-Look (call-check)

This is the key quality improvement over raw heuristic scanning. For each candidate that passed stages 1–3:

1. Open the ELF binary on disk (same device, path from minidump — no sysroot needed)
2. Use ELF PT_LOAD segments to map `virtual_address → file_offset`
3. Read 4 bytes at `raw_return_address − 4` (the potential call instruction)
4. Check the encoding against known call patterns

**What it eliminates:** C++ vtable pointers, `std::function` closures, global function pointers, exception handler addresses, PLT entries — any executable address stored on the stack that is NOT a return site.

**Fail-open:** if the binary cannot be opened, the frame is accepted. The check only rejects when the binary IS accessible and the bytes definitively are NOT a call instruction.

**Disable:** pass `--no-call-check` when running without device binaries (e.g. remote offline analysis).

#### Call Instruction Encodings

| Architecture | Instruction | Encoding check |
|---|---|---|
| ARM64 | `BL imm26` | `(insn & 0xFC000000) == 0x94000000` |
| ARM64 | `BLR Xn` | `(insn & 0xFFFFFC1F) == 0xD63F0000` |
| ARM64 | `BLRAA/BLRAB` (PAC) | `(insn & 0xFEFFF800) == 0xD63F0800` |
| ARM32 Thumb2 | `BL T1` | `(h1 & 0xF800)==0xF000 && (h2 & 0xD000)==0xD000` |
| ARM32 Thumb2 | `BLX T2` | `(h1 & 0xF800)==0xF000 && (h2 & 0xD001)==0xC000` |
| ARM32 ARM-mode | `BL` (any condition) | `(insn & 0x0F000000) == 0x0B000000` |
| ARM32 ARM-mode | `BLX imm` | `(insn & 0xFE000000) == 0xFA000000` |
| ARM32 ARM-mode | `BLX Rm` (indirect) | `(insn & 0x0FF000F0) == 0x01200030` |

#### ELF VA-to-file-offset mapping

```
load_bias = module->base - min(p_vaddr of PT_LOAD segments)
elf_va    = candidate_va - load_bias
For each PT_LOAD: if p_vaddr ≤ elf_va < p_vaddr + p_filesz:
    file_offset = p_offset + (elf_va - p_vaddr)
```

Works with fully **stripped** ELF binaries because stripping removes only symbol tables and DWARF sections — it never removes PT_LOAD headers or `.text` code.

#### Architecture coverage

| Architecture | Insn width | BL check | Notes |
|---|---|---|---|
| ARM64 (AArch64) | Fixed 4 B | ✅ Simple | Read 4 B at `ra − 4` |
| ARM32 Thumb2 | 4 B (BL/BLX) | ✅ Works | Read 4 B at `ra − 4` |
| ARM32 ARM-mode | Fixed 4 B | ✅ Works | Read 4 B at `ra − 4` |
| x86/AMD64 | Variable 1–15 B | ⚠ Complex | Needs backward scan (out of scope) |
| MIPS | Fixed 4 B | ✅ Simple | Has delay slot — not supported yet |

### Return Address Adjustment

| Architecture | Subtraction | Rationale |
|---|---|---|
| ARM32 / Thumb | − 2 | Shortest Thumb BL is 2 bytes; points inside the call |
| ARM64 | − 4 | All AArch64 instructions are 4 bytes |

> Frame 0 (the PC register directly from the context) is **never** adjusted — it already points to the faulting instruction.

---

## Fingerprint Computation

```mermaid
flowchart TD
    A([CrashContext\nFrameEntry array\nuse_build_id flag]) --> B["Build prefix string\n'signal:N:code:M'"]
    B --> C{For each frame 0..N-1}
    C -->|module known| D{use_build_id?}
    D -->|true default| DA["Append:\n'|module_basename|build_id|hex_offset|'"]
    D -->|false --no-build-id| DB["Append:\n'|module_basename||hex_offset|'"]
    C -->|module unknown| E["Skip frame in hash\n(raw VA changes with ASLR)\nstill printed in backtrace"]
    DA --> F{more frames?}
    DB --> F
    E --> F
    F -->|Yes| C
    F -->|No| G{FINGERPRINT_MURMUR\ndefined?}
    G -->|No| H["CRC32\nSoftware: 256-entry LUT\nARMv8 hw: __crc32w intrinsic\npolynomial: 0xEDB88320"]
    G -->|Yes| I["MurmurHash3 x86_32\nseed = 0"]
    H --> J[32-bit hash → 8-digit hex]
    I --> J
    J --> K([stdout: FINGERPRINT: XXXXXXXX])

    style A fill:#e8f4f8,stroke:#2196f3
    style K fill:#e8f8e8,stroke:#4caf50
    style E fill:#fff3e0,stroke:#ff9800
```

### Fingerprint Design Properties

| Property | Detail |
|---|---|
| Unknown-module frames | Excluded from hash (raw VA is ASLR-unstable); still shown in backtrace |
| Build-id in token | Included by default; omit with `--no-build-id` for cross-firmware correlation |
| Signal code | Included (see note below) |
| Frame offset | Relative to module base — ASLR-stable |

> **Signal code note:** The same null-deref can generate `SIGSEGV` code 1 (`SEGV_MAPERR`) or code 2 (`SEGV_ACCERR`) depending on whether the faulting page happens to be mapped. This may occasionally split the same root cause into two buckets. If you observe this, compare fingerprints ignoring the code field.

### Example Fingerprint String (default, build-id on)

```
11:1|app_null_ptr|cfff90c0c3a9da10123ebf5b711494c7cf62fae3|3298|
    |app_null_ptr|cfff90c0c3a9da10123ebf5b711494c7cf62fae3|3dd8|...
```

### Example Fingerprint String (`--no-build-id`)

```
11:1|app_null_ptr||3298|
    |app_null_ptr||3dd8|...
```

The build ID is the raw ELF `.note.gnu.build-id` hex string (or a Breakpad PDB70 GUID), making the fingerprint unique to one specific binary build.

---

## Build System

```mermaid
flowchart TD
    cmake(["cmake -DARCH=&lt;target&gt;"])
    cmake --> host["ARCH=host  default\nNative toolchain\nbuild/host/"]
    cmake --> arm32["ARCH=arm32\narm-linux-gnueabihf-g++\n-march=armv7-a -mfpu=neon\nbuild/arm32/"]
    cmake --> arm64["ARCH=arm64\naarch64-linux-gnu-g++\n-march=armv8-a\nbuild/arm64/"]

    host  --> bin_h["build/host/src/breakpad_stackwalker"]
    arm32 --> bin_32["build/arm32/src/breakpad_stackwalker"]
    arm64 --> bin_64["build/arm64/src/breakpad_stackwalker"]

    opt(["FINGERPRINT_MURMUR=ON"])
    opt --> def["-DFINGERPRINT_MURMUR\ncompile flag"]
    bin_h --> def
    bin_32 --> def
    bin_64 --> def

    style cmake fill:#e3f2fd,stroke:#1565c0
    style opt   fill:#fff8e1,stroke:#f57f17
```

Common flags applied to all targets: `-O2 -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic`

---

## Memory Budget

All buffers are statically allocated in `breakpad_stackwalker.cpp`:

| Buffer | Type | Size |
|---|---|---|
| `g_modules` | `ModuleMap` | 256 × `ModuleEntry` (128 B each) ≈ 32 KB |
| `g_meminfo` | `MemInfoList` | 1024 × `MDRawMemoryInfo` (48 B each) ≈ 48 KB |
| `g_ctx` | `CrashContext` | < 1 KB |
| `g_frames` | `FrameEntry[64]` | 64 × 24 B ≈ 2 KB |
| `g_fp_string` | `char[4096]` | 4 KB |
| mmap window | `MdMap` | Entire `.dmp` file (typically 1–8 MB) |

Total static data: ≈ 86 KB. Stack and mmap window fit comfortably within the 512 KB target on a dedicated thread.

---

## Verbose Output

When `-v` is passed, `DLOG()` emits `[DBG]` lines to stderr at every stage. Example:

```
[DBG] md_map_open: size=3842048 fd=3
[DBG] stream_index: found ThreadList      rva=0x00000030 size=2048
[DBG] stream_index: found ModuleList      rva=0x00000830 size=16384
[DBG] stream_index: found Exception       rva=0x00004830 size=152
[DBG] stream_index: found SystemInfo      rva=0x000048c8 size=96
[DBG] stream_index: found MemoryInfoList  rva=0x00004928 size=49152
[DBG] SystemInfo.processor_architecture = 0x8003
[DBG] architecture: ARM64 (from SystemInfo, arch=0x8003)
[DBG] exception: thread_id=1 signal=11 code=1
[DBG] thread_context: rva=0x0000207c size=796
[DBG] registers: PC=0xaaaae6293298 SP=0xffffcbf97ec0 LR=0xaaaae6293290
[DBG] scan_stack: 16 candidates accepted
[DBG] fingerprint input: signal:11:code:1|app_null_ptr|cfff9...|3298|...
```
