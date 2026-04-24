/*
 * fingerprint.cpp
 *
 * Tasks 8.2–8.5 implementation.
 */

#include "fingerprint.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * CRC32 (tasks 8.2, 8.3)
 *
 * Standard CRC32/ISO-HDLC (polynomial 0xEDB88320, reflected).
 * On ARMv8 with the CRC extension, the hardware instruction is used for
 * each 4-byte chunk, reducing the per-byte table loop to a minimum.
 * ========================================================================= */

#ifndef FINGERPRINT_MURMUR  /* CRC32 path */

#ifdef __ARM_FEATURE_CRC32
#  include <arm_acle.h>
#endif

/* 256-entry CRC32 table (generated once, read-only after init). */
static uint32_t crc32_table[256];
static bool     crc32_table_ready = false;

static void crc32_init_table(void) {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xEDB88320u & -(c & 1u));
        crc32_table[i] = c;
    }
    crc32_table_ready = true;
}

static uint32_t crc32_update(uint32_t crc,
                              const uint8_t* data, size_t len) {
    if (!crc32_table_ready) crc32_init_table();

    crc = ~crc;

#ifdef __ARM_FEATURE_CRC32
    /* Process 4 bytes at a time using the CRC32 hardware instruction. */
    while (len >= 4) {
        uint32_t word;
        memcpy(&word, data, 4);
        crc  = __crc32w(crc, word);
        data += 4;
        len  -= 4;
    }
#endif

    while (len--)
        crc = (crc >> 8) ^ crc32_table[(crc ^ *data++) & 0xFF];

    return ~crc;
}

static uint32_t fingerprint_hash(const char* str, size_t len) {
    return crc32_update(0u, reinterpret_cast<const uint8_t*>(str), len);
}

#else /* FINGERPRINT_MURMUR — MurmurHash3 32-bit */

static uint32_t murmur3_32(const char* key, size_t len, uint32_t seed) {
    const uint8_t* data  = reinterpret_cast<const uint8_t*>(key);
    const int      nblocks = (int)(len / 4);
    uint32_t       h1 = seed;

    const uint32_t c1 = 0xcc9e2d51u;
    const uint32_t c2 = 0x1b873593u;

    for (int i = 0; i < nblocks; ++i) {
        uint32_t k1;
        memcpy(&k1, data + i * 4, 4);

        k1 *= c1;
        k1  = (k1 << 15) | (k1 >> 17);
        k1 *= c2;

        h1 ^= k1;
        h1  = (h1 << 13) | (h1 >> 19);
        h1  = h1 * 5 + 0xe6546b64u;
    }

    /* Tail */
    const uint8_t* tail = data + nblocks * 4;
    uint32_t k1 = 0;
    switch (len & 3) {
        case 3: k1 ^= (uint32_t)tail[2] << 16; /* fall through */
        case 2: k1 ^= (uint32_t)tail[1] << 8;  /* fall through */
        case 1: k1 ^= tail[0];
                k1 *= c1;
                k1  = (k1 << 15) | (k1 >> 17);
                k1 *= c2;
                h1 ^= k1;
    }

    /* Finalisation */
    h1 ^= (uint32_t)len;
    h1 ^= h1 >> 16; h1 *= 0x85ebca6bu;
    h1 ^= h1 >> 13; h1 *= 0xc2b2ae35u;
    h1 ^= h1 >> 16;
    return h1;
}

static uint32_t fingerprint_hash(const char* str, size_t len) {
    return murmur3_32(str, len, 0u);
}

#endif /* FINGERPRINT_MURMUR */

/* =========================================================================
 * format_frame  (task 8.1)
 * ========================================================================= */
int format_frame(const FrameEntry* frame, char* buf, size_t bufsz,
                 bool use_build_id) {
    if (frame->module) {
        uint64_t offset = frame->addr - frame->module->base;
        return snprintf(buf, bufsz, "|%s|%s|%llx|",
                        frame->module->name,
                        use_build_id ? frame->module->build_id : "",
                        (unsigned long long)offset);
    } else {
        /* Unknown-module frames carry a raw virtual address that changes
         * every run on ASLR systems.  Returning 0 causes compute_fingerprint
         * to skip this frame in the hash, preserving fingerprint stability.
         * The frame is still printed in the backtrace by print_frame(). */
        (void)buf; (void)bufsz; (void)use_build_id;
        return 0;
    }
}

/* =========================================================================
 * compute_fingerprint  (tasks 8.4, 8.5)
 * ========================================================================= */
uint32_t compute_fingerprint(const CrashContext* ctx,
                             const FrameEntry*   frames,
                             int                 nframes,
                             char*               str_out,
                             size_t              str_bufsz,
                             bool                use_build_id) {
    /* Build the fingerprint string into str_out, truncating gracefully. */
    size_t pos = 0;

    /* Header: signal number : signal code */
    int n = snprintf(str_out + pos, str_bufsz - pos,
                     "%u:%u",
                     ctx->signal_number, ctx->signal_code);
    if (n > 0 && (size_t)n < str_bufsz - pos) pos += (size_t)n;

    /* Append each frame token */
    for (int i = 0; i < nframes && pos + 4 < str_bufsz; ++i) {
        char frame_buf[256];
        int flen = format_frame(&frames[i], frame_buf, sizeof(frame_buf),
                                use_build_id);
        if (flen <= 0) continue;

        size_t copy = (size_t)flen;
        if (copy > str_bufsz - pos - 1)
            copy = str_bufsz - pos - 1;

        memcpy(str_out + pos, frame_buf, copy);
        pos += copy;
    }
    str_out[pos] = '\0';

    return fingerprint_hash(str_out, pos);
}
