# breakpad_lite

A lightweight, self-contained ARM Linux crash analysis tool that reads Google Breakpad minidump files and produces a human-readable stack trace plus a deterministic crash fingerprint — **no symbol files required, no Breakpad library dependency**.

---

## Overview

When a device crashes, the Linux kernel (augmented with a Breakpad-compatible crash handler) writes a `.dmp` minidump file. `breakpad_stackwalker` reads that file and:

1. Identifies the crashing thread and signal.
2. Detects CPU architecture (ARM32 / ARM64 / ARM64-old format).
3. Heuristically walks the call stack using executable-range filtering.
4. Resolves each frame to a loaded module and a relative offset.
5. Computes a reproducible 32-bit fingerprint that uniquely identifies the crash location across many builds.

### Design Constraints

| Constraint | Value |
|---|---|
| Peak RAM usage | ≤ 512 KB |
| Binary size | ≤ 128 KB (stripped) |
| External runtime deps | None (libc only) |
| C++ standard | C++14, `-fno-exceptions -fno-rtti` |
| Supported targets | ARMv7-A hard-float, AArch64, native host |
| Supported minidump arches | ARM32, ARM64 (new format), ARM64 (old Breakpad format) |

---

## Quick Start

### Build (host / development)

```bash
cmake -B build/host
cmake --build build/host --target breakpad_stackwalker
```

### Cross-compile for ARM32

```bash
cmake -B build/arm32 -DARCH=arm32
cmake --build build/arm32 --target breakpad_stackwalker
```

### Cross-compile for ARM64

```bash
cmake -B build/arm64 -DARCH=arm64
cmake --build build/arm64 --target breakpad_stackwalker
```

Required cross-compilers: `arm-linux-gnueabihf-g++` (ARM32) and `aarch64-linux-gnu-g++` (ARM64).

### Run

```bash
breakpad_stackwalker [--verbose] [--no-call-check] [--no-build-id] <crash.dmp>
```

| Flag | Effect |
|---|---|
| `-v`, `--verbose` | Print `[DBG]` trace lines to stderr at each pipeline stage |
| `--no-call-check` | Disable BL/BLX instruction back-look (default: **enabled**). Use when running offline without access to the device binaries |
| `--no-build-id` | Omit the ELF build-id from each frame token in the fingerprint (default: **included**). Use for cross-firmware root-cause correlation or rapid dev-rebuild workflows where you want identical crashes on different builds to match |

---

## Output Format

```
signal 11 (code 1)
Backtrace (17 frames):
  #0   app_null_ptr + 0x3298  [cfff90c0c3a9da10123ebf5b711494c7cf62fae3]
  #1   app_null_ptr + 0x3dd8  [cfff90c0c3a9da10123ebf5b711494c7cf62fae3]
  #2   libstdc++.so.6 + 0xd31f8  [a012b2bb77110e84b266cd7425b50e57427abb02]
  ...
FINGERPRINT: 02d46a5d
```

| Field | Description |
|---|---|
| `signal N (code N)` | POSIX signal number and sub-code from MDException |
| `module + 0xoffset` | Module basename and relative virtual address |
| `[build_id]` | ELF note hex string or Breakpad GUID |
| `<unknown> @ 0xaddr` | Frame address that did not resolve to any loaded module |
| `FINGERPRINT: XXXXXXXX` | 8-digit hex CRC32 (or MurmurHash3) of the full backtrace string |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | I/O error (file not found, mmap failed) |
| `2` | Parse error (bad magic, stream missing, context out of bounds) |

---

## Fingerprint Stability

The fingerprint input string encodes:

```
<signal>:<code>|module|build_id|offset||module|build_id|offset|...
```

Because offsets are relative to module load addresses, the fingerprint is stable across ASLR reboots as long as the binary is unchanged. Two crashes in the same function with the same call stack will always produce the same fingerprint, regardless of when or where in RAM the process was loaded.

**Unknown-module frames** (addresses that do not resolve to any loaded module) are excluded from the fingerprint hash entirely. They are still printed in the backtrace, but including a raw virtual address in the hash would make the fingerprint non-reproducible across reboots on ASLR systems.

### Build-ID in the fingerprint

By default the ELF build-id is included in each frame token, anchoring the fingerprint to a specific compiled binary:

| Scenario | With build-id (default) | `--no-build-id` |
|---|---|---|
| Same firmware, same crash twice | Same fingerprint ✓ | Same fingerprint ✓ |
| Same bug fixed in new firmware at same offset | Different fingerprint ✓ | Same fingerprint ✗ |
| Same root cause, offset shifted by recompile | Different fingerprint ✓ | Different fingerprint ✓ |
| Dev rebuild — same bug, new build-id each time | Different fingerprint (false new) | Same fingerprint ✓ |
| Module has no build-id in the minidump | Both modes produce identical output | — |

For **production fleet** use, leave the default on. Use `--no-build-id` only in development CI or for cross-firmware triage.

### Hash Algorithm

| Algorithm | How to Enable | Characteristics |
|---|---|---|
| CRC32 (default) | Default; uses ARMv8 hw intrinsic when available | Fast, 32-bit, ISO-HDLC polynomial |
| MurmurHash3 | `-DFINGERPRINT_MURMUR=ON` | Better avalanche, same output width |

---

## Build Options

| CMake Variable | Default | Description |
|---|---|---|
| `ARCH` | `host` | Target: `arm32`, `arm64`, or `host` |
| `FINGERPRINT_MURMUR` | `OFF` | Use MurmurHash3 instead of CRC32 |

---

## Source Layout

```
breakpad_lite/
├── CMakeLists.txt              Root build: ARCH selection + cross-toolchain
├── src/
│   ├── CMakeLists.txt          Per-source build flags, install rule
│   ├── breakpad_types.h        Minidump struct definitions (no SDK dep)
│   ├── log.h                   DLOG() macro, g_verbose declaration
│   ├── minidump_map.{h,cpp}    mmap I/O + bounds-checked pointer helper
│   ├── stream_index.{h,cpp}    Directory parsing, O(1) stream lookup
│   ├── module_map.{h,cpp}      Module registry, range queries, build-ID
│   ├── thread_extract.{h,cpp}  Context extraction, arch detection
│   ├── stack_scanner.{h,cpp}   Heuristic stack walk
│   ├── fingerprint.{h,cpp}     CRC32 / MurmurHash3 fingerprinting
│   └── breakpad_stackwalker.cpp  main(): pipeline orchestration
└── tests/
    ├── gen_minidump.py         Synthetic minidump generator
    ├── check_output.py         Output validator
    ├── test_arm32.dmp          Synthetic ARM32 test fixture
    └── *.dmp                   Real-world production minidumps
```

---

## Testing

### Synthetic test (ARM32)

```bash
python3 tests/gen_minidump.py -o /tmp/test.dmp
python3 tests/check_output.py ./build/host/src/breakpad_stackwalker /tmp/test.dmp
```

### Real-world dumps

```bash
# ARM32 production crash (tr69hostif)
./build/host/src/breakpad_stackwalker tests/macD452EE84BF0E_dat*.dmp

# ARM64 old-format crash (app_null_ptr)
./build/host/src/breakpad_stackwalker /tmp/765ebcec-cce3-490c-077e2691-b5082666.dmp
```

### Verbose mode

```bash
./build/host/src/breakpad_stackwalker -v tests/test_arm32.dmp 2>&1 | grep '\[DBG\]'
```

---

## Architecture Reference

See [architecture.md](architecture.md) for:
- Processing pipeline diagram
- Module dependency graph
- Architecture detection flow
- Minidump file layout
- Stack scanning algorithm
- Fingerprint computation
