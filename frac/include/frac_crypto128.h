/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * frac_crypto128.h — Dual-Licensed (Kernel & Userspace) 128-Bit Cryptographic
 *                    Boundary Authentication Primitives for frac v2.2:
 *   1. SipHash-2-4-128 (Aumasson-Bernstein 128-bit keyed PRF/MAC, zero-alloc)
 *   2. Constant-time 16-byte tag verification (`frac_ct_eq16`)
 *   3. RFC 2104 HMAC-SHA256 & HMAC-SHA256-128 (userspace, zero-alloc)
 *
 * Designed for high-throughput (>2 GB/s) 128-bit authenticated IPC boundaries,
 * fail-closed .n4ss policy / snapshot verification, and shared Linux kernel
 * (`/dev/softspace0`) <-> userspace (`frac-engine`) canonical parity.
 */

#ifndef FRAC_CRYPTO128_H
#define FRAC_CRYPTO128_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "frac_sha256.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

static inline uint64_t frac_c128_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64u - b));
}

static inline uint64_t frac_c128_le64_load(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8u) |
           ((uint64_t)p[2] << 16u) |
           ((uint64_t)p[3] << 24u) |
           ((uint64_t)p[4] << 32u) |
           ((uint64_t)p[5] << 40u) |
           ((uint64_t)p[6] << 48u) |
           ((uint64_t)p[7] << 56u);
}

static inline void frac_c128_le64_store(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
    p[4] = (uint8_t)((v >> 32u) & 0xFFu);
    p[5] = (uint8_t)((v >> 40u) & 0xFFu);
    p[6] = (uint8_t)((v >> 48u) & 0xFFu);
    p[7] = (uint8_t)((v >> 56u) & 0xFFu);
}

#define FRAC_SIPROUND(v0, v1, v2, v3) do {          \
    (v0) += (v1);                                   \
    (v1) = frac_c128_rotl64((v1), 13u);             \
    (v1) ^= (v0);                                   \
    (v0) = frac_c128_rotl64((v0), 32u);             \
    (v2) += (v3);                                   \
    (v3) = frac_c128_rotl64((v3), 16u);             \
    (v3) ^= (v2);                                   \
    (v0) += (v3);                                   \
    (v3) = frac_c128_rotl64((v3), 21u);             \
    (v3) ^= (v0);                                   \
    (v2) += (v1);                                   \
    (v1) = frac_c128_rotl64((v1), 17u);             \
    (v1) ^= (v2);                                   \
    (v2) = frac_c128_rotl64((v2), 32u);             \
} while (0)

/*
 * Standard SipHash-2-4-128 (Aumasson & Bernstein):
 * Computes a 128-bit (16-byte) cryptographic MAC over `in[0..inlen-1]` under
 * 128-bit secret key `key[0..15]`. Zero heap allocation, kernel+userspace safe.
 */
static inline void frac_siphash24_128(const uint8_t key[16],
                                      const void *in, size_t inlen,
                                      uint8_t out[16]) {
    const uint8_t *ni = (const uint8_t *)in;
    const uint8_t *end = ni + (inlen - (inlen & 7u));
    const size_t left = inlen & 7u;
    uint64_t k0 = frac_c128_le64_load(key);
    uint64_t k1 = frac_c128_le64_load(key + 8u);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = ((uint64_t)inlen) << 56u;

    /* 128-bit SipHash domain separator */
    v1 ^= 0xeeULL;

    for (; ni != end; ni += 8u) {
        uint64_t m = frac_c128_le64_load(ni);
        v3 ^= m;
        FRAC_SIPROUND(v0, v1, v2, v3);
        FRAC_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    switch (left) {
    case 7u: b |= ((uint64_t)ni[6]) << 48u; /* fallthrough */
    case 6u: b |= ((uint64_t)ni[5]) << 40u; /* fallthrough */
    case 5u: b |= ((uint64_t)ni[4]) << 32u; /* fallthrough */
    case 4u: b |= ((uint64_t)ni[3]) << 24u; /* fallthrough */
    case 3u: b |= ((uint64_t)ni[2]) << 16u; /* fallthrough */
    case 2u: b |= ((uint64_t)ni[1]) << 8u;  /* fallthrough */
    case 1u: b |= ((uint64_t)ni[0]);        /* fallthrough */
    case 0u: break;
    }

    v3 ^= b;
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    frac_c128_le64_store(out, v0 ^ v1 ^ v2 ^ v3);

    v1 ^= 0xddULL;
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    FRAC_SIPROUND(v0, v1, v2, v3);
    frac_c128_le64_store(out + 8u, v0 ^ v1 ^ v2 ^ v3);
}

/* Constant-time 16-byte MAC comparison (returns 1 if equal, 0 if unequal). */
static inline int frac_ct_eq16(const uint8_t a[16], const uint8_t b[16]) {
    uint32_t diff = 0u;
    size_t i;
    for (i = 0u; i < 16u; ++i) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return diff == 0u ? 1 : 0;
}

/* Official Aumasson-Bernstein SipHash-2-4-128 KAT (len=0 and len=15). */
static inline int frac_siphash24_128_selftest(void) {
    static const uint8_t kKey[16] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu, 0x0fu
    };
    static const uint8_t kIn15[15] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0au, 0x0bu, 0x0cu, 0x0du, 0x0eu
    };
    static const uint8_t kExp0[16] = {
        0xa3u, 0x81u, 0x7fu, 0x04u, 0xbau, 0x25u, 0xa8u, 0xe6u,
        0x6du, 0xf6u, 0x72u, 0x14u, 0xc7u, 0x55u, 0x02u, 0x93u
    };
    static const uint8_t kExp15[16] = {
        0x54u, 0x93u, 0xe9u, 0x99u, 0x33u, 0xb0u, 0xa8u, 0x11u,
        0x7eu, 0x08u, 0xecu, 0x0fu, 0x97u, 0xcfu, 0xc3u, 0xd9u
    };
    uint8_t got0[16], got15[16];
    frac_siphash24_128(kKey, kIn15, 0u, got0);
    frac_siphash24_128(kKey, kIn15, 15u, got15);
    return (frac_ct_eq16(got0, kExp0) && frac_ct_eq16(got15, kExp15)) ? 1 : 0;
}

#ifndef __KERNEL__

static inline void frac_hmac_sha256_128(const uint8_t *key, size_t key_len,
                                        const void *data, size_t data_len,
                                        uint8_t out16[16]) {
    uint8_t full[32];
    frac_hmac_sha256(key, key_len, data, data_len, full);
    memcpy(out16, full, 16u);
}

/* RFC 4231 Test Case 2 KAT for HMAC-SHA256. */
static inline int frac_hmac_sha256_selftest(void) {
    static const uint8_t kKey[4] = { 'J', 'e', 'f', 'e' };
    static const char kMsg[] = "what do ya want for nothing?";
    static const uint8_t kExp[32] = {
        0x5bu, 0xdcu, 0xc1u, 0x46u, 0xbfu, 0x60u, 0x75u, 0x4eu,
        0x6au, 0x04u, 0x24u, 0x26u, 0x08u, 0x95u, 0x75u, 0xc7u,
        0x5au, 0x00u, 0x3fu, 0x08u, 0x9du, 0x27u, 0x39u, 0x83u,
        0x9du, 0xecu, 0x58u, 0xb9u, 0x64u, 0xecu, 0x38u, 0x43u
    };
    uint8_t got[32];
    frac_hmac_sha256(kKey, 4u, kMsg, 28u, got);
    return (frac_ct_eq16(got, kExp) && frac_ct_eq16(got + 16u, kExp + 16u)) ? 1 : 0;
}

#endif /* !__KERNEL__ */

#undef FRAC_SIPROUND

#ifdef __cplusplus
}
#endif

#endif /* FRAC_CRYPTO128_H */
