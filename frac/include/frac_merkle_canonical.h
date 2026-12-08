/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * frac_merkle_canonical.h — Shared Kernel & Userspace Canonical RFC 8949 CBOR
 *                           Preimage Serializers for 8-Tier 4-ary Softspace
 *                           "jolt.creature.v2\0" SHA-256 Merkle Trees.
 *
 * Zero heap allocations: operates strictly on caller-provided fixed buffers so
 * Linux kernel `/dev/softspace0` (`softspace_cavity_main.c`) and userspace
 * `frac-engine` (`frac_cavity.cpp`) compile identically and produce bit-exact
 * SHA-256 Merkle roots across all 4,096 Skilling 3D Hilbert pages and 8 tiers
 * {100, 94, 42, 33, 23, 18, 7, 1}.
 */

#ifndef FRAC_MERKLE_CANONICAL_H
#define FRAC_MERKLE_CANONICAL_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define FRAC_MERKLE_DOMAIN_PREFIX_LEN 17u
#define FRAC_MERKLE_LEAF_PREIMAGE_CAP 128u
#define FRAC_MERKLE_TIER_PREIMAGE_CAP 256u
#define FRAC_MERKLE_NUM_TIERS         8u
#define FRAC_MERKLE_MAX_ARITY         4u

static inline const uint8_t *frac_merkle_domain_prefix(void) {
    static const uint8_t kDomain[FRAC_MERKLE_DOMAIN_PREFIX_LEN] = {
        'j', 'o', 'l', 't', '.', 'c', 'r', 'e', 'a', 't', 'u', 'r', 'e', '.', 'v', '2', 0u
    };
    return kDomain;
}

static inline uint32_t frac_merkle_tier_label(size_t tier_idx) {
    static const uint32_t kTiers[FRAC_MERKLE_NUM_TIERS] = {
        100u, 94u, 42u, 33u, 23u, 18u, 7u, 1u
    };
    return (tier_idx < FRAC_MERKLE_NUM_TIERS) ? kTiers[tier_idx] : 0u;
}

/* Deterministic RFC 8949 Section 4.2 minimal-width CBOR head encoder. */
static inline size_t frac_merkle_cbor_put_head(uint8_t *buf, size_t pos, size_t cap,
                                               uint8_t major, uint64_t val) {
    uint8_t hi = (uint8_t)(major << 5u);
    if (val < 24ull) {
        if (pos + 1u > cap) return cap + 1u;
        buf[pos++] = (uint8_t)(hi | (uint8_t)val);
    } else if (val <= 0xFFull) {
        if (pos + 2u > cap) return cap + 1u;
        buf[pos++] = (uint8_t)(hi | 24u);
        buf[pos++] = (uint8_t)(val & 0xFFu);
    } else if (val <= 0xFFFFull) {
        if (pos + 3u > cap) return cap + 1u;
        buf[pos++] = (uint8_t)(hi | 25u);
        buf[pos++] = (uint8_t)((val >> 8u) & 0xFFu);
        buf[pos++] = (uint8_t)(val & 0xFFu);
    } else if (val <= 0xFFFFFFFFull) {
        if (pos + 5u > cap) return cap + 1u;
        buf[pos++] = (uint8_t)(hi | 26u);
        buf[pos++] = (uint8_t)((val >> 24u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 16u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 8u)  & 0xFFu);
        buf[pos++] = (uint8_t)(val & 0xFFu);
    } else {
        if (pos + 9u > cap) return cap + 1u;
        buf[pos++] = (uint8_t)(hi | 27u);
        buf[pos++] = (uint8_t)((val >> 56u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 48u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 40u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 32u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 24u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 16u) & 0xFFu);
        buf[pos++] = (uint8_t)((val >> 8u)  & 0xFFu);
        buf[pos++] = (uint8_t)(val & 0xFFu);
    }
    return pos;
}

static inline size_t frac_merkle_cbor_put_uint(uint8_t *buf, size_t pos, size_t cap, uint64_t val) {
    return frac_merkle_cbor_put_head(buf, pos, cap, 0u, val);
}

static inline size_t frac_merkle_cbor_put_bstr(uint8_t *buf, size_t pos, size_t cap,
                                               const uint8_t *data, size_t len) {
    pos = frac_merkle_cbor_put_head(buf, pos, cap, 2u, (uint64_t)len);
    if (pos > cap || len > cap - pos) return cap + 1u;
    if (len > 0u) memcpy(buf + pos, data, len);
    return pos + len;
}

/*
 * Formats canonical leaf preimage into `out_buf[128]`:
 *   "jolt.creature.v2\0" (17 B) ||
 *   CBOR map(5): {
 *     1: ord,
 *     2: [xyz[0], xyz[1], xyz[2]],
 *     3: vessel_d12,
 *     4: page_bytes,
 *     5: bstr(32, raw_page_sha256)
 *   }
 * Returns 0 on success, -1 on invalid argument or buffer overflow.
 */
static inline int frac_merkle_format_leaf_preimage(uint16_t ord,
                                                   const uint8_t xyz[3],
                                                   uint8_t vessel_d12,
                                                   uint32_t page_bytes,
                                                   const uint8_t raw_page_sha256[32],
                                                   uint8_t out_buf[128],
                                                   size_t *out_len) {
    const size_t cap = FRAC_MERKLE_LEAF_PREIMAGE_CAP;
    size_t pos = 0u;

    if (!xyz || !raw_page_sha256 || !out_buf || !out_len)
        return -1;

    memcpy(out_buf, frac_merkle_domain_prefix(), FRAC_MERKLE_DOMAIN_PREFIX_LEN);
    pos = FRAC_MERKLE_DOMAIN_PREFIX_LEN;

    /* map(5) with ascending integer keys 1..5 */
    pos = frac_merkle_cbor_put_head(out_buf, pos, cap, 5u, 5ull);

    /* 1: ord */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 1ull);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)ord);

    /* 2: [x, y, z] */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 2ull);
    pos = frac_merkle_cbor_put_head(out_buf, pos, cap, 4u, 3ull);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)xyz[0]);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)xyz[1]);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)xyz[2]);

    /* 3: vessel_d12 */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 3ull);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)vessel_d12);

    /* 4: page_bytes */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 4ull);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)page_bytes);

    /* 5: bstr(32, raw_page_sha256) */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 5ull);
    pos = frac_merkle_cbor_put_bstr(out_buf, pos, cap, raw_page_sha256, 32u);

    if (pos > cap)
        return -1;

    *out_len = pos;
    return 0;
}

/*
 * Formats canonical internal tier node preimage into `out_buf[256]`:
 *   "jolt.creature.v2\0" (17 B) ||
 *   CBOR map(2): {
 *     1: tier_label,
 *     2: [bstr(32, child_0), ..., bstr(32, child_{num_children-1})]
 *   }
 * Supports 1..4 children (4-ary Softspace Merkle tree).
 * Returns 0 on success, -1 on invalid argument or buffer overflow.
 */
static inline int frac_merkle_format_tier_preimage(uint32_t tier_label,
                                                   const uint8_t *child_digests_32,
                                                   size_t num_children,
                                                   uint8_t out_buf[256],
                                                   size_t *out_len) {
    const size_t cap = FRAC_MERKLE_TIER_PREIMAGE_CAP;
    size_t pos = 0u;
    size_t i;

    if (!child_digests_32 || !out_buf || !out_len ||
        num_children == 0u || num_children > FRAC_MERKLE_MAX_ARITY)
        return -1;

    memcpy(out_buf, frac_merkle_domain_prefix(), FRAC_MERKLE_DOMAIN_PREFIX_LEN);
    pos = FRAC_MERKLE_DOMAIN_PREFIX_LEN;

    /* map(2) with ascending integer keys 1..2 */
    pos = frac_merkle_cbor_put_head(out_buf, pos, cap, 5u, 2ull);

    /* 1: tier_label */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 1ull);
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, (uint64_t)tier_label);

    /* 2: array(num_children) of bstr(32) */
    pos = frac_merkle_cbor_put_uint(out_buf, pos, cap, 2ull);
    pos = frac_merkle_cbor_put_head(out_buf, pos, cap, 4u, (uint64_t)num_children);
    for (i = 0u; i < num_children; ++i) {
        pos = frac_merkle_cbor_put_bstr(out_buf, pos, cap, child_digests_32 + i * 32u, 32u);
    }

    if (pos > cap)
        return -1;

    *out_len = pos;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* FRAC_MERKLE_CANONICAL_H */
