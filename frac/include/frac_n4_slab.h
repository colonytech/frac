/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * frac_n4_slab.h — Portable C11/C++17 Pure-Softspace N4 Full-H32 Dual-Slab
 *                  Codec, Keyed ARX MAC32 + 11-Bit Parity, N3a 0-Byte
 *                  Provenance Trits, Runtime-Dispatched AVX2+FMA FWHT32,
 *                  N2 Zero-Copy Sparse Involutory XOR Overlays, Reversible
 *                  XOR History, and Verified Sealed `.n4ss` Policy Codec.
 *
 * Key invariants:
 *   - FracParticle16 (16-byte aligned): c0, c1, c2 carry 56 payload bits +
 *     N3a provenance trit (0..2, rejecting 3 fail-closed) + 11-bit inline
 *     payload/trit parity inside finite IEEE-754 float32 words in [0.5, 1.0)
 *     (`0x3F000000 | mant23`); c3 carries keyed 4-round ARX MAC32.
 *   - N4 Full-H32 (FWHT32 + 6-bit coarse outer + 6-bit residual inner):
 *     32 float32s (128 B) -> 4 outer particles (64 B, 1.00x Scout bandwidth)
 *     + 4 inner particles (64 B, 2.00x Master bandwidth) = 128 B = 1.00x total RAM.
 *   - N2 Bitwise XOR overlays & history: involutory (A ^ B ^ B == A), zero float
 *     drift (`restore_abs_err == 0.0`) for arbitrary non-dyadic deltas, plus
 *     lock-free read-only `N2` overlay decode for parallel Scout waves.
 */

#ifndef FRAC_N4_SLAB_H
#define FRAC_N4_SLAB_H

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define FRAC_N4_HAVE_X86_AVX2_DISPATCH 1
#else
#define FRAC_N4_HAVE_X86_AVX2_DISPATCH 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define FRAC_N4_BLOCK               32u
#define FRAC_N4_PARTICLES_PER_BLOCK 4u
#define FRAC_N4_MAC_KEY             0x50F7A432u

/* N3a 0-byte provenance trits encoded in particle m2[11:10] */
#define FRAC_N3A_PROV_BASE          0u
#define FRAC_N3A_PROV_PROPOSED      1u
#define FRAC_N3A_PROV_VERIFIED      2u

#if defined(__cplusplus)
struct alignas(16) FracParticle16 {
    uint32_t c0;
    uint32_t c1;
    uint32_t c2;
    uint32_t c3;
};
static_assert(sizeof(FracParticle16) == 16u, "FracParticle16 must be 16 bytes");
static_assert(alignof(FracParticle16) == 16u, "FracParticle16 must be 16-byte aligned");
#else
typedef struct FracParticle16 {
    _Alignas(16) uint32_t c0;
    uint32_t c1;
    uint32_t c2;
    uint32_t c3;
} FracParticle16;
_Static_assert(sizeof(FracParticle16) == 16u, "FracParticle16 must be 16 bytes");
_Static_assert(_Alignof(FracParticle16) == 16u, "FracParticle16 must be 16-byte aligned");
#endif

typedef struct FracN4Slab {
    size_t          n_blocks;
    FracParticle16 *outer;
    FracParticle16 *inner;
    uint8_t        *prov;
    uint32_t        epoch;
} FracN4Slab;

typedef struct FracXorOverlay {
    uint32_t        n_touched;
    uint32_t       *blk;
    FracParticle16 *xo;
    FracParticle16 *xi;
} FracXorOverlay;

typedef struct FracXorDelta {
    size_t          n_blocks;
    FracParticle16 *xo;
    FracParticle16 *xi;
    uint8_t        *prev_prov;
    uint32_t        prev_epoch;
} FracXorDelta;

typedef struct FracXorHistory {
    FracXorDelta *d;
    size_t        n;
    size_t        cap;
    size_t        bytes;
} FracXorHistory;

/* ---- Portable low-level bit & float32 helpers ---- */

static inline uint32_t frac_n4_rotl32(uint32_t x, uint32_t r) {
    return (x << r) | (x >> (32u - r));
}

static inline uint32_t frac_n4_rotr32(uint32_t x, uint32_t r) {
    return (x >> r) | (x << (32u - r));
}

static inline uint32_t frac_n4_f32_to_u32(float f) {
    uint32_t u = 0u;
    memcpy(&u, &f, sizeof(u));
    return u;
}

static inline float frac_n4_u32_to_f32(uint32_t u) {
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static inline int frac_n4_clampi(int v, int lo, int hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline void *frac_n4_zalloc(size_t bytes) {
    size_t sz = (bytes == 0u) ? 16u : ((bytes + 15u) & ~(size_t)15u);
    return calloc(1u, sz);
}

/* Involutory bitwise XOR float32 scalar helpers (zero drift for arbitrary deltas) */
static inline uint32_t frac_f32_xor_mask(float base_f32, float eff_f32) {
    return frac_n4_f32_to_u32(base_f32) ^ frac_n4_f32_to_u32(eff_f32);
}

static inline float frac_f32_xor_apply(float v_f32, uint32_t xor_mask) {
    return frac_n4_u32_to_f32(frac_n4_f32_to_u32(v_f32) ^ xor_mask);
}

/* ---- Hardened Keyed 4-Round ARX MAC32 & IEEE-754 [0.5, 1.0) Particle16 Codec ---- */

static inline uint32_t frac_n4_mac32_keyed(uint32_t m0, uint32_t m1, uint32_t m2,
                                           uint32_t gidx, uint32_t key) {
    uint32_t a = m0 ^ (key + 0x9E3779B9u);
    uint32_t b = m1 ^ (gidx * 2654435761u + 0x85EBCA6Bu);
    uint32_t c = m2 ^ ((key ^ gidx) * 2246822519u + 0xC2B2AE35u);
    a += b; c = frac_n4_rotr32(c ^ a, 13u);
    b += c; a = frac_n4_rotr32(a ^ b, 7u);
    c += a; b = frac_n4_rotr32(b ^ c, 17u);
    a += b; c = frac_n4_rotr32(c ^ a, 11u);
    return (a ^ b ^ c) * 0x27D4EB2Fu;
}

static inline uint32_t frac_n4_mac32(uint32_t c0, uint32_t c1, uint32_t c2, uint32_t gidx) {
    return frac_n4_mac32_keyed(c0 & 0x007FFFFFu, c1 & 0x007FFFFFu, c2 & 0x007FFFFFu,
                               gidx, FRAC_N4_MAC_KEY);
}

static inline FracParticle16 frac_n4_enc_particle56(uint64_t bits56, uint32_t trit, uint32_t gidx) {
    uint32_t lo32 = (uint32_t)(bits56 & 0xFFFFFFFFull) ^ (gidx * 2654435761u + 0x9E3779B9u);
    uint32_t hi24 = (uint32_t)((bits56 >> 32u) & 0xFFFFFFull)
                  ^ ((gidx * 2246822519u + 0x85EBCA6Bu) & 0xFFFFFFu);
    uint32_t tmod = trit % 3u;
    uint32_t par  = (lo32 ^ hi24 ^ (tmod * 0x5A5u)) & 0x7FFu;
    uint32_t m0   = lo32 & 0x007FFFFFu;
    uint32_t m1   = ((lo32 >> 23u) | ((hi24 & 0x3FFFu) << 9u)) & 0x007FFFFFu;
    uint32_t m2   = ((hi24 >> 14u) | (tmod << 10u) | (par << 12u)) & 0x007FFFFFu;
    FracParticle16 p;
    p.c0 = 0x3F000000u | m0;
    p.c1 = 0x3F000000u | m1;
    p.c2 = 0x3F000000u | m2;
    p.c3 = frac_n4_mac32_keyed(m0, m1, m2, gidx, FRAC_N4_MAC_KEY);
    return p;
}

/* Fail-closed strict verification: IEEE-754 [0.5, 1.0) prefix + ARX MAC32 + trit<3 + 11-bit parity */
static inline int frac_n4_verify_particle_mac(FracParticle16 p, uint32_t gidx) {
    uint32_t m0, m1, m2, lo32_enc, hi24_enc, tmod, par;
    if (((p.c0 | p.c1 | p.c2) & 0xFF800000u) != 0x3F000000u ||
        (p.c0 & 0xFF800000u) != 0x3F000000u ||
        (p.c1 & 0xFF800000u) != 0x3F000000u ||
        (p.c2 & 0xFF800000u) != 0x3F000000u) {
        return 0;
    }
    m0 = p.c0 & 0x007FFFFFu;
    m1 = p.c1 & 0x007FFFFFu;
    m2 = p.c2 & 0x007FFFFFu;
    if (p.c3 != frac_n4_mac32_keyed(m0, m1, m2, gidx, FRAC_N4_MAC_KEY)) {
        return 0;
    }
    tmod = (m2 >> 10u) & 0x3u;
    if (tmod >= 3u) {
        return 0;
    }
    lo32_enc = m0 | ((m1 & 0x1FFu) << 23u);
    hi24_enc = ((m1 >> 9u) & 0x3FFFu) | ((m2 & 0x3FFu) << 14u);
    par = (lo32_enc ^ hi24_enc ^ (tmod * 0x5A5u)) & 0x7FFu;
    return (((m2 >> 12u) & 0x7FFu) == par) ? 1 : 0;
}

static inline uint64_t frac_n4_dec_particle56(FracParticle16 p, uint32_t gidx,
                                              uint32_t *trit_out, uint32_t *mac_ok_out) {
    uint32_t m0, m1, m2, lo32_enc, hi24_enc, lo32, hi24, tmod, par;
    int prefix_ok = ((p.c0 & 0xFF800000u) == 0x3F000000u &&
                     (p.c1 & 0xFF800000u) == 0x3F000000u &&
                     (p.c2 & 0xFF800000u) == 0x3F000000u);
    m0 = p.c0 & 0x007FFFFFu;
    m1 = p.c1 & 0x007FFFFFu;
    m2 = p.c2 & 0x007FFFFFu;
    lo32_enc = m0 | ((m1 & 0x1FFu) << 23u);
    hi24_enc = ((m1 >> 9u) & 0x3FFFu) | ((m2 & 0x3FFu) << 14u);
    tmod = (m2 >> 10u) & 0x3u;
    par = (lo32_enc ^ hi24_enc ^ (tmod * 0x5A5u)) & 0x7FFu;
    if (mac_ok_out) {
        int mac_ok = prefix_ok &&
                     (tmod < 3u) &&
                     (((m2 >> 12u) & 0x7FFu) == par) &&
                     (p.c3 == frac_n4_mac32_keyed(m0, m1, m2, gidx, FRAC_N4_MAC_KEY));
        *mac_ok_out = mac_ok ? 1u : 0u;
    }
    lo32 = lo32_enc ^ (gidx * 2654435761u + 0x9E3779B9u);
    hi24 = (hi24_enc ^ ((gidx * 2246822519u + 0x85EBCA6Bu) & 0xFFFFFFu)) & 0xFFFFFFu;
    if (trit_out) {
        *trit_out = (tmod < 3u) ? tmod : 0u;
    }
    return ((uint64_t)lo32) | (((uint64_t)hi24) << 32u);
}

/* Fast fail-closed MAC+prefix+trit+parity verification for an N4 block (no FWHT32) */
static inline uint32_t frac_n4_verify_block_mac(const FracParticle16 po[4],
                                                const FracParticle16 *pi,
                                                uint32_t blk) {
    uint32_t gp = blk * FRAC_N4_PARTICLES_PER_BLOCK;
    uint32_t bad = 0u;
    int k;
    for (k = 0; k < 4; ++k) {
        if (!frac_n4_verify_particle_mac(po[k], gp + (uint32_t)k)) bad++;
    }
    if (pi) {
        for (k = 0; k < 4; ++k) {
            if (!frac_n4_verify_particle_mac(pi[k], gp + (uint32_t)k)) bad++;
        }
    }
    return bad;
}

/* ---- FWHT32 (Runtime-Dispatched AVX2+FMA + Portable 5-Stage Unrolled) ---- */

static inline uint32_t frac_n4_sign_mask32(uint32_t blk) {
    uint32_t x = (blk * 0x9E3779B9u) ^ 0xA5A5A5A5u;
    x ^= x >> 16u;
    x *= 0x85EBCA6Bu;
    x ^= x >> 13u;
    x *= 0xC2B2AE35u;
    x ^= x >> 16u;
    return x;
}

static inline void frac_fwht32_scalar(float v[32]) {
    const float inv_s = 0.17677669529663688f; /* 1 / sqrt(32) */
    int i;
    /* Stage 1 (len = 1) */
    for (i = 0; i < 32; i += 2) {
        float a = v[i], b = v[i + 1];
        v[i] = a + b;
        v[i + 1] = a - b;
    }
    /* Stage 2 (len = 2) */
    for (i = 0; i < 32; i += 4) {
        float a0 = v[i], a1 = v[i + 1], b0 = v[i + 2], b1 = v[i + 3];
        v[i] = a0 + b0; v[i + 2] = a0 - b0;
        v[i + 1] = a1 + b1; v[i + 3] = a1 - b1;
    }
    /* Stage 3 (len = 4) */
    for (i = 0; i < 32; i += 8) {
        int j;
        for (j = 0; j < 4; ++j) {
            float a = v[i + j], b = v[i + j + 4];
            v[i + j] = a + b;
            v[i + j + 4] = a - b;
        }
    }
    /* Stage 4 (len = 8) */
    for (i = 0; i < 32; i += 16) {
        int j;
        for (j = 0; j < 8; ++j) {
            float a = v[i + j], b = v[i + j + 8];
            v[i + j] = a + b;
            v[i + j + 8] = a - b;
        }
    }
    /* Stage 5 (len = 16) + 1/sqrt(32) normalization */
    for (i = 0; i < 16; ++i) {
        float a = v[i], b = v[i + 16];
        v[i] = (a + b) * inv_s;
        v[i + 16] = (a - b) * inv_s;
    }
}

#if FRAC_N4_HAVE_X86_AVX2_DISPATCH
static __attribute__((noinline, target("avx2,fma"))) void frac_fwht32_avx2(float v[32]) {
    const __m256 s1 = _mm256_setr_ps(1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f);
    const __m256 s2 = _mm256_setr_ps(1.0f, 1.0f, -1.0f, -1.0f, 1.0f, 1.0f, -1.0f, -1.0f);
    const __m256 s3 = _mm256_setr_ps(1.0f, 1.0f, 1.0f, 1.0f, -1.0f, -1.0f, -1.0f, -1.0f);
    const __m256 inv_s = _mm256_set1_ps(0.17677669529663688f);

    __m256 r0 = _mm256_loadu_ps(v + 0);
    __m256 r1 = _mm256_loadu_ps(v + 8);
    __m256 r2 = _mm256_loadu_ps(v + 16);
    __m256 r3 = _mm256_loadu_ps(v + 24);

    /* Stage 1 (len = 1): [a, b] -> [a+b, a-b] */
    r0 = _mm256_fmadd_ps(r0, s1, _mm256_permute_ps(r0, 0xB1));
    r1 = _mm256_fmadd_ps(r1, s1, _mm256_permute_ps(r1, 0xB1));
    r2 = _mm256_fmadd_ps(r2, s1, _mm256_permute_ps(r2, 0xB1));
    r3 = _mm256_fmadd_ps(r3, s1, _mm256_permute_ps(r3, 0xB1));

    /* Stage 2 (len = 2): [a, b, c, d] -> [a+c, b+d, a-c, b-d] */
    r0 = _mm256_fmadd_ps(r0, s2, _mm256_permute_ps(r0, 0x4E));
    r1 = _mm256_fmadd_ps(r1, s2, _mm256_permute_ps(r1, 0x4E));
    r2 = _mm256_fmadd_ps(r2, s2, _mm256_permute_ps(r2, 0x4E));
    r3 = _mm256_fmadd_ps(r3, s2, _mm256_permute_ps(r3, 0x4E));

    /* Stage 3 (len = 4): [lo, hi] -> [lo+hi, lo-hi] */
    r0 = _mm256_fmadd_ps(r0, s3, _mm256_permute2f128_ps(r0, r0, 0x01));
    r1 = _mm256_fmadd_ps(r1, s3, _mm256_permute2f128_ps(r1, r1, 0x01));
    r2 = _mm256_fmadd_ps(r2, s3, _mm256_permute2f128_ps(r2, r2, 0x01));
    r3 = _mm256_fmadd_ps(r3, s3, _mm256_permute2f128_ps(r3, r3, 0x01));

    /* Stage 4 (len = 8) */
    __m256 t0 = _mm256_add_ps(r0, r1);
    __m256 t1 = _mm256_sub_ps(r0, r1);
    __m256 t2 = _mm256_add_ps(r2, r3);
    __m256 t3 = _mm256_sub_ps(r2, r3);

    /* Stage 5 (len = 16) + 1/sqrt(32) scale */
    _mm256_storeu_ps(v + 0,  _mm256_mul_ps(_mm256_add_ps(t0, t2), inv_s));
    _mm256_storeu_ps(v + 8,  _mm256_mul_ps(_mm256_add_ps(t1, t3), inv_s));
    _mm256_storeu_ps(v + 16, _mm256_mul_ps(_mm256_sub_ps(t0, t2), inv_s));
    _mm256_storeu_ps(v + 24, _mm256_mul_ps(_mm256_sub_ps(t1, t3), inv_s));
}
#endif

static inline void frac_fwht32(float v[32]) {
#if FRAC_N4_HAVE_X86_AVX2_DISPATCH
    if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma")) {
        frac_fwht32_avx2(v);
        return;
    }
#endif
    frac_fwht32_scalar(v);
}

static inline void frac_n4_apply_sign_mask32(const float in32[32], uint32_t smask, float out32[32]) {
    int i;
    for (i = 0; i < 32; ++i) {
        uint32_t u = frac_n4_f32_to_u32(in32[i]) ^ (((smask >> (uint32_t)i) & 1u) << 31u);
        out32[i] = frac_n4_u32_to_f32(u);
    }
}

static inline void frac_n4_pack_q32(const int q[32], uint32_t scale_bits, uint64_t b[4]) {
    int i;
    b[0] = ((uint64_t)(scale_bits & 3u)) << 54u;
    b[1] = ((uint64_t)((scale_bits >> 2u) & 3u)) << 54u;
    b[2] = ((uint64_t)((scale_bits >> 4u) & 3u)) << 54u;
    b[3] = ((uint64_t)((scale_bits >> 6u) & 0x3FFFFFFu)) << 30u;
    for (i = 0; i < 9; ++i) b[0] |= ((uint64_t)(uint32_t)(q[i] + 32)) << (6 * i);
    for (i = 0; i < 9; ++i) b[1] |= ((uint64_t)(uint32_t)(q[9 + i] + 32)) << (6 * i);
    for (i = 0; i < 9; ++i) b[2] |= ((uint64_t)(uint32_t)(q[18 + i] + 32)) << (6 * i);
    for (i = 0; i < 5; ++i) b[3] |= ((uint64_t)(uint32_t)(q[27 + i] + 32)) << (6 * i);
}

static inline void frac_n4_unpack_set_q32(const uint64_t b[4], float v[32]) {
    uint32_t sb = (uint32_t)((b[0] >> 54u) & 3u)
                | ((uint32_t)((b[1] >> 54u) & 3u) << 2u)
                | ((uint32_t)((b[2] >> 54u) & 3u) << 4u)
                | ((uint32_t)((b[3] >> 30u) & 0x3FFFFFFu) << 6u);
    float d = frac_n4_u32_to_f32(sb);
    int i;
    for (i = 0; i < 9; ++i) v[i]      = (float)((int)((b[0] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 9; ++i) v[9 + i]  = (float)((int)((b[1] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 9; ++i) v[18 + i] = (float)((int)((b[2] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 5; ++i) v[27 + i] = (float)((int)((b[3] >> (6 * i)) & 63u) - 32) * d;
}

static inline void frac_n4_unpack_add_q32(const uint64_t b[4], float v[32]) {
    uint32_t sb = (uint32_t)((b[0] >> 54u) & 3u)
                | ((uint32_t)((b[1] >> 54u) & 3u) << 2u)
                | ((uint32_t)((b[2] >> 54u) & 3u) << 4u)
                | ((uint32_t)((b[3] >> 30u) & 0x3FFFFFFu) << 6u);
    float d = frac_n4_u32_to_f32(sb);
    int i;
    for (i = 0; i < 9; ++i) v[i]      += (float)((int)((b[0] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 9; ++i) v[9 + i]  += (float)((int)((b[1] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 9; ++i) v[18 + i] += (float)((int)((b[2] >> (6 * i)) & 63u) - 32) * d;
    for (i = 0; i < 5; ++i) v[27 + i] += (float)((int)((b[3] >> (6 * i)) & 63u) - 32) * d;
}

static inline void frac_n4_seal_block(const float w32[32], uint32_t blk,
                                      uint32_t prov, uint32_t epoch,
                                      FracParticle16 po[4], FracParticle16 pi[4]) {
    uint32_t smask = frac_n4_sign_mask32(blk);
    float v[32];
    float resid[32];
    int q1[32], q2[32];
    float vmax = 0.0f, rmax = 0.0f;
    float d1, inv_d1, d2, inv_d2;
    uint64_t b[4], rb[4];
    uint32_t e, tr_o[4], gp;
    int i, k;

    frac_n4_apply_sign_mask32(w32, smask, v);
    frac_fwht32(v);

    for (i = 0; i < 32; ++i) {
        float av = fabsf(v[i]);
        if (av > vmax) vmax = av;
    }
    d1 = vmax / 31.0f;
    inv_d1 = (d1 > 1e-30f) ? (1.0f / d1) : 0.0f;
    for (i = 0; i < 32; ++i) {
        q1[i] = frac_n4_clampi((int)rintf(v[i] * inv_d1), -31, 31);
        resid[i] = v[i] - (float)q1[i] * d1;
        {
            float ar = fabsf(resid[i]);
            if (ar > rmax) rmax = ar;
        }
    }
    d2 = rmax / 31.0f;
    inv_d2 = (d2 > 1e-30f) ? (1.0f / d2) : 0.0f;
    for (i = 0; i < 32; ++i) {
        q2[i] = frac_n4_clampi((int)rintf(resid[i] * inv_d2), -31, 31);
    }

    frac_n4_pack_q32(q1, frac_n4_f32_to_u32(d1), b);
    frac_n4_pack_q32(q2, frac_n4_f32_to_u32(d2), rb);

    e = epoch % 27u;
    tr_o[0] = prov % 3u;
    tr_o[1] = e % 3u;
    tr_o[2] = (e / 3u) % 3u;
    tr_o[3] = (e / 9u) % 3u;
    gp = blk * FRAC_N4_PARTICLES_PER_BLOCK;
    for (k = 0; k < 4; ++k) {
        po[k] = frac_n4_enc_particle56(b[k], tr_o[k], gp + (uint32_t)k);
        pi[k] = frac_n4_enc_particle56(rb[k], prov % 3u, gp + (uint32_t)k);
    }
}

/*
 * Decodes 1 N4 block (32 float32s). Pass `pi = NULL` for 1.00x Scout outer decode,
 * or non-NULL `pi` for 2.00x Master dual-slab decode.
 * Returns number of inline MAC32/prefix/trit/parity verification failures (0 == clean).
 */
static inline uint32_t frac_n4_decode_block(const FracParticle16 po[4],
                                            const FracParticle16 *pi,
                                            uint32_t blk,
                                            float out32[32],
                                            uint32_t *prov_out) {
    uint32_t gp = blk * FRAC_N4_PARTICLES_PER_BLOCK;
    uint32_t bad = 0u, tr = 0u, ok = 0u;
    uint64_t b[4];
    float v[32];
    uint32_t smask;
    int k;

    for (k = 0; k < 4; ++k) {
        b[k] = frac_n4_dec_particle56(po[k], gp + (uint32_t)k, (k == 0) ? &tr : NULL, &ok);
        if (!ok) bad++;
    }
    if (prov_out) *prov_out = tr;

    frac_n4_unpack_set_q32(b, v);
    if (pi) {
        uint64_t rb[4];
        for (k = 0; k < 4; ++k) {
            rb[k] = frac_n4_dec_particle56(pi[k], gp + (uint32_t)k, NULL, &ok);
            if (!ok) bad++;
        }
        frac_n4_unpack_add_q32(rb, v);
    }

    frac_fwht32(v);
    smask = frac_n4_sign_mask32(blk);
    frac_n4_apply_sign_mask32(v, smask, out32);
    return bad;
}

/*
 * Zero-copy read-only N2 overlay decode: decodes `(po ^ xo, pi ^ xi)` without
 * mutating the shared immutable N4 root slab (safe for lock-free parallel scouts).
 */
static inline uint32_t frac_n4_decode_block_with_ov(const FracParticle16 po[4],
                                                    const FracParticle16 *pi,
                                                    const FracParticle16 xo[4],
                                                    const FracParticle16 *xi,
                                                    uint32_t blk,
                                                    float out32[32],
                                                    uint32_t *prov_out) {
    FracParticle16 eff_o[4];
    FracParticle16 eff_i[4];
    int k;
    for (k = 0; k < 4; ++k) {
        eff_o[k].c0 = po[k].c0 ^ xo[k].c0;
        eff_o[k].c1 = po[k].c1 ^ xo[k].c1;
        eff_o[k].c2 = po[k].c2 ^ xo[k].c2;
        eff_o[k].c3 = po[k].c3 ^ xo[k].c3;
    }
    if (pi && xi) {
        for (k = 0; k < 4; ++k) {
            eff_i[k].c0 = pi[k].c0 ^ xi[k].c0;
            eff_i[k].c1 = pi[k].c1 ^ xi[k].c1;
            eff_i[k].c2 = pi[k].c2 ^ xi[k].c2;
            eff_i[k].c3 = pi[k].c3 ^ xi[k].c3;
        }
        return frac_n4_decode_block(eff_o, eff_i, blk, out32, prov_out);
    }
    return frac_n4_decode_block(eff_o, NULL, blk, out32, prov_out);
}

/* ---- FracN4Slab Lifecycle & Bulk Operations ---- */

static inline int frac_n4_slab_alloc(FracN4Slab *s, size_t n_blocks) {
    if (!s || n_blocks == 0u) return -1;
    memset(s, 0, sizeof(*s));
    s->n_blocks = n_blocks;
    s->outer = (FracParticle16 *)frac_n4_zalloc(n_blocks * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16));
    s->inner = (FracParticle16 *)frac_n4_zalloc(n_blocks * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16));
    s->prov  = (uint8_t *)frac_n4_zalloc(n_blocks);
    if (!s->outer || !s->inner || !s->prov) {
        free(s->outer);
        free(s->inner);
        free(s->prov);
        memset(s, 0, sizeof(*s));
        return -1;
    }
    s->epoch = 0u;
    return 0;
}

static inline void frac_n4_slab_free(FracN4Slab *s) {
    if (!s) return;
    free(s->outer);
    free(s->inner);
    free(s->prov);
    memset(s, 0, sizeof(*s));
}

static inline void frac_n4_slab_copy(FracN4Slab *dst, const FracN4Slab *src) {
    size_t pt_bytes = src->n_blocks * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16);
    memcpy(dst->outer, src->outer, pt_bytes);
    memcpy(dst->inner, src->inner, pt_bytes);
    memcpy(dst->prov, src->prov, src->n_blocks);
    dst->epoch = src->epoch;
}

static inline int frac_n4_slab_equal(const FracN4Slab *a, const FracN4Slab *b) {
    size_t pt_bytes;
    if (!a || !b || a->n_blocks != b->n_blocks) return 0;
    pt_bytes = a->n_blocks * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16);
    return (memcmp(a->outer, b->outer, pt_bytes) == 0 &&
            memcmp(a->inner, b->inner, pt_bytes) == 0) ? 1 : 0;
}

static inline uint32_t frac_n4_slab_seal_all(FracN4Slab *s, const float *w,
                                             uint32_t prov, uint32_t epoch) {
    uint32_t bad = 0u;
    size_t blk;
    s->epoch = epoch;
    for (blk = 0u; blk < s->n_blocks; ++blk) {
        FracParticle16 *po = &s->outer[blk * FRAC_N4_PARTICLES_PER_BLOCK];
        FracParticle16 *pi = &s->inner[blk * FRAC_N4_PARTICLES_PER_BLOCK];
        frac_n4_seal_block(w + blk * FRAC_N4_BLOCK, (uint32_t)blk, prov, epoch, po, pi);
        s->prov[blk] = (uint8_t)(prov % 3u);
        bad += frac_n4_verify_block_mac(po, pi, (uint32_t)blk);
    }
    return bad;
}

static inline uint32_t frac_n4_slab_decode_all(const FracN4Slab *s, float *w, int use_inner) {
    uint32_t bad = 0u;
    size_t blk;
    for (blk = 0u; blk < s->n_blocks; ++blk) {
        bad += frac_n4_decode_block(&s->outer[blk * FRAC_N4_PARTICLES_PER_BLOCK],
                                    use_inner ? &s->inner[blk * FRAC_N4_PARTICLES_PER_BLOCK] : NULL,
                                    (uint32_t)blk, w + blk * FRAC_N4_BLOCK, NULL);
    }
    return bad;
}

static inline void frac_n4_xor_into(FracParticle16 *dst, const FracParticle16 *x, size_t n) {
    uint64_t *d64 = (uint64_t *)dst;
    const uint64_t *x64 = (const uint64_t *)x;
    size_t i, n64 = n * 2u;
    for (i = 0u; i < n64; ++i) {
        d64[i] ^= x64[i];
    }
}

/* ---- N2 Sparse Bitwise XOR Overlays ---- */

static inline void frac_n4_ov_free(FracXorOverlay *ov) {
    if (!ov) return;
    free(ov->blk);
    free(ov->xo);
    free(ov->xi);
    memset(ov, 0, sizeof(*ov));
}

static inline size_t frac_n4_ov_bytes(const FracXorOverlay *ov) {
    if (!ov) return 0u;
    return (size_t)ov->n_touched * (sizeof(uint32_t) + 8u * sizeof(FracParticle16));
}

static inline uint32_t frac_n4_ov_build(FracXorOverlay *ov, const FracN4Slab *base,
                                        const float *w_target, const uint8_t *touched,
                                        uint32_t prov, uint32_t epoch) {
    uint32_t n = 0u, j = 0u, t, bad = 0u;
    size_t b;
    memset(ov, 0, sizeof(*ov));
    for (b = 0u; b < base->n_blocks; ++b) {
        if (touched[b]) n++;
    }
    ov->n_touched = n;
    ov->blk = (uint32_t *)frac_n4_zalloc((size_t)(n ? n : 1u) * sizeof(uint32_t));
    ov->xo  = (FracParticle16 *)frac_n4_zalloc((size_t)(n ? n : 1u) * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16));
    ov->xi  = (FracParticle16 *)frac_n4_zalloc((size_t)(n ? n : 1u) * FRAC_N4_PARTICLES_PER_BLOCK * sizeof(FracParticle16));
    if (!ov->blk || !ov->xo || !ov->xi) {
        frac_n4_ov_free(ov);
        return 1u;
    }
    for (b = 0u; b < base->n_blocks; ++b) {
        if (touched[b]) ov->blk[j++] = (uint32_t)b;
    }
    for (t = 0u; t < n; ++t) {
        uint32_t blk = ov->blk[t];
        FracParticle16 po[4], pi[4];
        int k;
        frac_n4_seal_block(w_target + (size_t)blk * FRAC_N4_BLOCK, blk, prov, epoch, po, pi);
        bad += frac_n4_verify_block_mac(po, pi, blk);
        for (k = 0; k < 4; ++k) {
            const FracParticle16 *bo = &base->outer[(size_t)blk * 4u + (size_t)k];
            const FracParticle16 *bi = &base->inner[(size_t)blk * 4u + (size_t)k];
            FracParticle16 *xo = &ov->xo[(size_t)t * 4u + (size_t)k];
            FracParticle16 *xi = &ov->xi[(size_t)t * 4u + (size_t)k];
            xo->c0 = bo->c0 ^ po[k].c0;
            xo->c1 = bo->c1 ^ po[k].c1;
            xo->c2 = bo->c2 ^ po[k].c2;
            xo->c3 = bo->c3 ^ po[k].c3;
            xi->c0 = bi->c0 ^ pi[k].c0;
            xi->c1 = bi->c1 ^ pi[k].c1;
            xi->c2 = bi->c2 ^ pi[k].c2;
            xi->c3 = bi->c3 ^ pi[k].c3;
        }
    }
    return bad;
}

static inline void frac_n4_ov_toggle(FracN4Slab *s, const FracXorOverlay *ov) {
    uint32_t t;
    for (t = 0u; t < ov->n_touched; ++t) {
        size_t blk = (size_t)ov->blk[t];
        frac_n4_xor_into(&s->outer[blk * 4u], &ov->xo[(size_t)t * 4u], 4u);
        frac_n4_xor_into(&s->inner[blk * 4u], &ov->xi[(size_t)t * 4u], 4u);
    }
}

/* Zero-copy read-only decode of an entire slab with an N2 overlay applied without mutating `base` */
static inline uint32_t frac_n4_slab_decode_with_ov(const FracN4Slab *base,
                                                   const FracXorOverlay *ov,
                                                   float *w,
                                                   int use_inner,
                                                   uint32_t *prov0_out) {
    uint32_t bad = 0u;
    uint32_t ti = 0u;
    size_t blk;
    for (blk = 0u; blk < base->n_blocks; ++blk) {
        const FracParticle16 *po = &base->outer[blk * FRAC_N4_PARTICLES_PER_BLOCK];
        const FracParticle16 *pi = use_inner ? &base->inner[blk * FRAC_N4_PARTICLES_PER_BLOCK] : NULL;
        uint32_t *p_out = (blk == 0u) ? prov0_out : NULL;
        if (ov && ti < ov->n_touched && ov->blk[ti] == (uint32_t)blk) {
            bad += frac_n4_decode_block_with_ov(
                po, pi,
                &ov->xo[(size_t)ti * FRAC_N4_PARTICLES_PER_BLOCK],
                use_inner ? &ov->xi[(size_t)ti * FRAC_N4_PARTICLES_PER_BLOCK] : NULL,
                (uint32_t)blk, w + blk * FRAC_N4_BLOCK, p_out);
            ti++;
        } else {
            bad += frac_n4_decode_block(po, pi, (uint32_t)blk, w + blk * FRAC_N4_BLOCK, p_out);
        }
    }
    return bad;
}

/* ---- Reversible XOR Commit History & Bit-Exact Unfold ---- */

static inline void frac_n4_hist_init(FracXorHistory *h) {
    if (h) memset(h, 0, sizeof(*h));
}

static inline void frac_n4_hist_free(FracXorHistory *h) {
    size_t i;
    if (!h) return;
    for (i = 0u; i < h->n; ++i) {
        free(h->d[i].xo);
        free(h->d[i].xi);
        free(h->d[i].prev_prov);
    }
    free(h->d);
    memset(h, 0, sizeof(*h));
}

static inline int frac_n4_hist_push(FracXorHistory *h, size_t n_blocks,
                                    FracParticle16 *xo, FracParticle16 *xi,
                                    uint8_t *prev_prov, uint32_t prev_epoch) {
    size_t np = n_blocks * FRAC_N4_PARTICLES_PER_BLOCK;
    if (h->n == h->cap) {
        size_t nc = h->cap ? (h->cap * 2u) : 16u;
        FracXorDelta *nd = (FracXorDelta *)realloc(h->d, nc * sizeof(FracXorDelta));
        if (!nd) return -1;
        h->d = nd;
        h->cap = nc;
    }
    h->d[h->n].n_blocks   = n_blocks;
    h->d[h->n].xo         = xo;
    h->d[h->n].xi         = xi;
    h->d[h->n].prev_prov  = prev_prov;
    h->d[h->n].prev_epoch = prev_epoch;
    h->n++;
    h->bytes += 2u * np * sizeof(FracParticle16) + n_blocks;
    return 0;
}

static inline int frac_n4_slab_install(FracN4Slab *cur, const FracN4Slab *stg, FracXorHistory *h) {
    size_t np, i;
    FracParticle16 *xo, *xi;
    uint8_t *prev_prov = NULL;
    uint32_t prev_epoch;

    if (!cur || !stg || cur->n_blocks != stg->n_blocks) return -1;
    np = cur->n_blocks * FRAC_N4_PARTICLES_PER_BLOCK;
    xo = (FracParticle16 *)frac_n4_zalloc(np * sizeof(FracParticle16));
    xi = (FracParticle16 *)frac_n4_zalloc(np * sizeof(FracParticle16));
    if (h) prev_prov = (uint8_t *)frac_n4_zalloc(cur->n_blocks);
    if (!xo || !xi || (h && !prev_prov)) {
        free(xo);
        free(xi);
        free(prev_prov);
        return -1;
    }

    for (i = 0u; i < np; ++i) {
        xo[i].c0 = cur->outer[i].c0 ^ stg->outer[i].c0;
        xo[i].c1 = cur->outer[i].c1 ^ stg->outer[i].c1;
        xo[i].c2 = cur->outer[i].c2 ^ stg->outer[i].c2;
        xo[i].c3 = cur->outer[i].c3 ^ stg->outer[i].c3;
        xi[i].c0 = cur->inner[i].c0 ^ stg->inner[i].c0;
        xi[i].c1 = cur->inner[i].c1 ^ stg->inner[i].c1;
        xi[i].c2 = cur->inner[i].c2 ^ stg->inner[i].c2;
        xi[i].c3 = cur->inner[i].c3 ^ stg->inner[i].c3;
    }
    prev_epoch = cur->epoch;
    if (prev_prov) memcpy(prev_prov, cur->prov, cur->n_blocks);

    frac_n4_xor_into(cur->outer, xo, np);
    frac_n4_xor_into(cur->inner, xi, np);
    memcpy(cur->prov, stg->prov, cur->n_blocks);
    cur->epoch = stg->epoch;

    if (h) {
        if (frac_n4_hist_push(h, cur->n_blocks, xo, xi, prev_prov, prev_epoch) != 0) {
            /* Roll back to keep history & slab consistent on OOM */
            frac_n4_xor_into(cur->outer, xo, np);
            frac_n4_xor_into(cur->inner, xi, np);
            memcpy(cur->prov, prev_prov, cur->n_blocks);
            cur->epoch = prev_epoch;
            free(xo);
            free(xi);
            free(prev_prov);
            return -1;
        }
    } else {
        free(xo);
        free(xi);
    }
    return 0;
}

static inline int frac_n4_hist_unfold_one(FracN4Slab *cur, FracXorHistory *h) {
    FracXorDelta *top;
    size_t np;
    if (!cur || !h || h->n == 0u) return -1;
    top = &h->d[h->n - 1u];
    if (top->n_blocks != cur->n_blocks) return -1;
    np = cur->n_blocks * FRAC_N4_PARTICLES_PER_BLOCK;
    frac_n4_xor_into(cur->outer, top->xo, np);
    frac_n4_xor_into(cur->inner, top->xi, np);
    if (top->prev_prov) memcpy(cur->prov, top->prev_prov, cur->n_blocks);
    cur->epoch = top->prev_epoch;
    free(top->xo);
    free(top->xi);
    free(top->prev_prov);
    h->n--;
    h->bytes -= 2u * np * sizeof(FracParticle16) + cur->n_blocks;
    return 0;
}

static inline size_t frac_n4_hist_unfold_all(FracN4Slab *cur, FracXorHistory *h) {
    size_t steps = 0u;
    if (!cur || !h) return 0u;
    while (h->n > 0u) {
        if (frac_n4_hist_unfold_one(cur, h) != 0) break;
        steps++;
    }
    return steps;
}

/* ---- P2/P3 Resolved 144-Sphere Mordell-Zeckendorf Pathway Cache (`frac llm`) ---- */

#define FRAC_SPHERE144_NODES 144u

typedef struct FracPathwayCacheEntry {
    uint64_t       query_key;
    uint16_t       node_idx;       /* 0..143 (12x12 Mordell CRT Fin 3 x Fin 4) */
    uint16_t       zeck10_mask;    /* 10-bit non-consecutive Fibonacci mask */
    uint8_t        mobius_w1;      /* 0=orientable, 1=Z/2Z Mobius double cover */
    uint8_t        valid;
    uint16_t       reserved;
    FracParticle16 daat_carrier;   /* Pass-H N3a=VERIFIED carrier binding entry */
    float          program32[32];  /* Resolved compact P2/P3 pathway vector (128 B) */
} FracPathwayCacheEntry;

typedef struct FracSphere144Cache {
    FracPathwayCacheEntry slots[FRAC_SPHERE144_NODES];
    uint64_t              hits;
    uint64_t              misses;
    uint64_t              tamper_rejections;
    uint64_t              storage_bytes_bypassed;
} FracSphere144Cache;

static inline uint16_t frac_zeckendorf10_encode(uint32_t v) {
    static const uint32_t fib10[10] = { 1u, 2u, 3u, 5u, 8u, 13u, 21u, 34u, 55u, 89u };
    uint32_t rem = (v < FRAC_SPHERE144_NODES) ? v : (v % FRAC_SPHERE144_NODES);
    uint16_t mask = 0u;
    int i;
    for (i = 9; i >= 0; --i) {
        if (rem >= fib10[i]) {
            mask = (uint16_t)(mask | (uint16_t)(1u << (unsigned)i));
            rem -= fib10[i];
        }
    }
    return mask;
}

static inline uint16_t frac_sphere144_node_index(uint64_t query_key) {
    uint64_t z = query_key ^ 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    z ^= (z >> 31u);
    return (uint16_t)(z % (uint64_t)FRAC_SPHERE144_NODES);
}

static inline uint64_t frac_pathway_entry_digest56(uint64_t query_key, uint16_t node_idx,
                                                   uint16_t zeck10, uint8_t mobius_w1,
                                                   const float program32[32]) {
    uint32_t h0 = (uint32_t)(query_key & 0xFFFFFFFFULL) ^ ((uint32_t)node_idx << 16u) ^ zeck10;
    uint32_t h1 = (uint32_t)(query_key >> 32u) ^ ((uint32_t)mobius_w1 * 0x9E3779B9u);
    uint32_t i;
    for (i = 0u; i < 32u; ++i) {
        uint32_t u = frac_n4_f32_to_u32(program32[i]);
        h0 = frac_n4_mac32_keyed(h0, u, h1, i, FRAC_N4_MAC_KEY);
        h1 ^= frac_n4_rotl32(u + i * 0x85EBCA6Bu, 7u);
    }
    return ((uint64_t)h0) | (((uint64_t)(h1 & 0x00FFFFFFu)) << 32u);
}

static inline void frac_sphere144_cache_init(FracSphere144Cache *c) {
    if (!c) return;
    memset(c, 0, sizeof(*c));
}

static inline int frac_sphere144_cache_put(FracSphere144Cache *c, uint64_t query_key,
                                           uint8_t mobius_w1, const float program32[32]) {
    uint16_t node, zmask;
    FracPathwayCacheEntry *e;
    uint64_t d56;
    if (!c || !program32) return 0;
    node = frac_sphere144_node_index(query_key);
    zmask = frac_zeckendorf10_encode(node);
    if ((zmask & (uint16_t)(zmask << 1u)) != 0u) return 0;
    e = &c->slots[node];
    e->query_key = query_key;
    e->node_idx = node;
    e->zeck10_mask = zmask;
    e->mobius_w1 = (uint8_t)(mobius_w1 & 1u);
    e->valid = 1u;
    e->reserved = 0u;
    memcpy(e->program32, program32, 32u * sizeof(float));
    d56 = frac_pathway_entry_digest56(query_key, node, zmask, e->mobius_w1, e->program32);
    e->daat_carrier = frac_n4_enc_particle56(d56, FRAC_N3A_PROV_VERIFIED, (uint32_t)node);
    return 1;
}

static inline int frac_sphere144_cache_lookup(FracSphere144Cache *c, uint64_t query_key,
                                              float out_program32[32], uint16_t *out_node,
                                              uint16_t *out_zeck10, uint64_t active_slice_bytes) {
    uint16_t node;
    const FracPathwayCacheEntry *e;
    uint64_t expected_d56, stored_d56;
    uint32_t m0, m1, m2, lo32, hi24;
    if (!c) return 0;
    node = frac_sphere144_node_index(query_key);
    e = &c->slots[node];
    if (!e->valid || e->query_key != query_key || e->node_idx != node) {
        c->misses++;
        return 0;
    }
    if ((e->zeck10_mask & (uint16_t)(e->zeck10_mask << 1u)) != 0u) {
        c->tamper_rejections++;
        return 0;
    }
    if (!frac_n4_verify_particle_mac(e->daat_carrier, (uint32_t)node) ||
        (((e->daat_carrier.c2 >> 10u) & 3u) != FRAC_N3A_PROV_VERIFIED)) {
        c->tamper_rejections++;
        return 0;
    }
    m0 = e->daat_carrier.c0 & 0x007FFFFFu;
    m1 = e->daat_carrier.c1 & 0x007FFFFFu;
    m2 = e->daat_carrier.c2 & 0x007FFFFFu;
    lo32 = (m0 | (m1 << 23u)) ^ ((uint32_t)node * 2654435761u + 0x9E3779B9u);
    hi24 = (((m1 >> 9u) | ((m2 & 0x3FFu) << 14u)) ^ ((uint32_t)node * 2246822519u + 0x85EBCA6Bu)) & 0xFFFFFFu;
    stored_d56 = ((uint64_t)lo32) | (((uint64_t)hi24) << 32u);
    expected_d56 = frac_pathway_entry_digest56(e->query_key, e->node_idx, e->zeck10_mask,
                                               e->mobius_w1, e->program32);
    if (stored_d56 != expected_d56) {
        c->tamper_rejections++;
        return 0;
    }
    if (out_program32) memcpy(out_program32, e->program32, 32u * sizeof(float));
    if (out_node) *out_node = e->node_idx;
    if (out_zeck10) *out_zeck10 = e->zeck10_mask;
    c->hits++;
    c->storage_bytes_bypassed += active_slice_bytes;
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* FRAC_N4_SLAB_H */
