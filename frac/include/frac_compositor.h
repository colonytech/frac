#ifndef FRAC_COMPOSITOR_H
#define FRAC_COMPOSITOR_H

// ============================================================================
// frac_compositor.h -- Pure-Softspace v2.0 Tiled N4 Dirty-Tile Compositor
//                      & Fast 1080p Orbital Pure-Softspace Video Renderer
//
// Self-contained C++17 + OpenMP substrate (inline FWHT32, Pass-H Particle16
// with keyed ARX MAC32 + N3a trits, N4 Full-H32 Dual-Slab codec, and
// involutory N2 bitwise XOR dirty-tile deltas).
//
// Zero synthetic proxies. Zero temp disk writes during RAM render/compositing.
// ============================================================================

#include "frac_cavity.h"
#include "frac_sha256.h"

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#endif

namespace frac {
namespace compositor {

static constexpr uint32_t N4_BLOCK_FLOATS   = 32u;
static constexpr uint32_t COMPOSITOR_MAC_KEY = 0x50F7C049u;
static constexpr uint32_t VIDEO_MAC_KEY      = 0x108050F7u;

// 16-byte IEEE-754 non-NaN Pass-H v2 Particle with inline keyed ARX MAC32
struct alignas(16) Particle16 {
    uint32_t c0;
    uint32_t c1;
    uint32_t c2;
    uint32_t c3;
};
static_assert(sizeof(Particle16) == 16, "Particle16 must be 16 bytes");

inline uint32_t f32_to_u32(float f) {
    uint32_t u = 0;
    std::memcpy(&u, &f, sizeof(u));
    return u;
}

inline float u32_to_f32(uint32_t u) {
    float f = 0.0f;
    std::memcpy(&f, &u, sizeof(f));
    return f;
}

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    n &= 31u;
    return n ? ((x >> n) | (x << (32u - n))) : x;
}

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}

inline uint64_t splitmix64(uint64_t& s) {
    uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline int clamp_i32(int v, int lo, int hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

// Live Linux /proc/self/io storage-layer write_bytes auditor (0 B zero-disk proof)
inline uint64_t read_proc_io_write_bytes() {
    FILE* f = std::fopen("/proc/self/io", "r");
    if (!f) {
        return 0ULL;
    }
    char line[128];
    uint64_t wb = 0ULL;
    while (std::fgets(line, static_cast<int>(sizeof(line)), f)) {
        if (std::strncmp(line, "write_bytes:", 12) == 0) {
            wb = static_cast<uint64_t>(std::strtoull(line + 12, nullptr, 10));
            break;
        }
    }
    std::fclose(f);
    return wb;
}

// Keyed ARX 32-bit MAC for fail-closed per-particle integrity
inline uint32_t mac32_words(uint32_t m0, uint32_t m1, uint32_t m2,
                            uint32_t gidx, uint32_t key) {
    uint32_t a = m0 ^ (key + 0x9E3779B9u);
    uint32_t b = m1 ^ (gidx * 2654435761u + 0x85EBCA6Bu);
    uint32_t c = m2 ^ ((key ^ gidx) * 2246822519u + 0xC2B2AE35u);
    a += b; c = rotr32(c ^ a, 13u);
    b += c; a = rotr32(a ^ b, 7u);
    c += a; b = rotr32(b ^ c, 17u);
    a += b; c = rotr32(c ^ a, 11u);
    return (a ^ b ^ c) * 0x27D4EB2Fu;
}

// Bijective 56-bit + N3a trit Pass-H v2 encoder with inline MAC32
inline Particle16 pass_h_encode(uint64_t bits56, uint32_t trit,
                                uint32_t gidx, uint32_t key) {
    uint32_t lo32 = static_cast<uint32_t>(bits56 & 0xFFFFFFFFULL) ^
                    (gidx * 2654435761u + 0x9E3779B9u);
    uint32_t hi24 = static_cast<uint32_t>((bits56 >> 32u) & 0xFFFFFFULL) ^
                    ((gidx * 2246822519u + 0x85EBCA6Bu) & 0xFFFFFFu);
    uint32_t tmod = trit % 3u;
    uint32_t m0   = lo32 & 0x007FFFFFu;
    uint32_t m1   = ((lo32 >> 23u) | ((hi24 & 0x3FFFu) << 9u)) & 0x007FFFFFu;
    uint32_t m2   = ((hi24 >> 14u) | ((tmod & 0x3u) << 10u) |
                     (((lo32 ^ hi24) & 0x7FFu) << 12u)) & 0x007FFFFFu;
    Particle16 p;
    p.c0 = 0x3F000000u | m0;
    p.c1 = 0x3F000000u | m1;
    p.c2 = 0x3F000000u | m2;
    p.c3 = mac32_words(m0, m1, m2, gidx, key);
    return p;
}

// Fail-closed 56-bit + N3a trit Pass-H v2 decoder with MAC32 + parity check
inline bool pass_h_decode(const Particle16& p, uint32_t gidx, uint32_t key,
                          uint64_t* bits56_out, uint32_t* trit_out) {
    if ((p.c0 & 0xFF800000u) != 0x3F000000u ||
        (p.c1 & 0xFF800000u) != 0x3F000000u ||
        (p.c2 & 0xFF800000u) != 0x3F000000u) {
        return false;
    }
    uint32_t m0 = p.c0 & 0x007FFFFFu;
    uint32_t m1 = p.c1 & 0x007FFFFFu;
    uint32_t m2 = p.c2 & 0x007FFFFFu;
    if (p.c3 != mac32_words(m0, m1, m2, gidx, key)) {
        return false;
    }
    uint32_t lo32_enc = m0 | ((m1 & 0x1FFu) << 23u);
    uint32_t hi24_enc = ((m1 >> 9u) & 0x3FFFu) | ((m2 & 0x3FFu) << 14u);
    uint32_t tmod     = (m2 >> 10u) & 0x3u;
    if (tmod >= 3u) {
        return false;
    }
    if (((m2 >> 12u) & 0x7FFu) != ((lo32_enc ^ hi24_enc) & 0x7FFu)) {
        return false;
    }
    uint32_t lo32 = lo32_enc ^ (gidx * 2654435761u + 0x9E3779B9u);
    uint32_t hi24 = hi24_enc ^ ((gidx * 2246822519u + 0x85EBCA6Bu) & 0xFFFFFFu);
    if (bits56_out) {
        *bits56_out = static_cast<uint64_t>(lo32) | (static_cast<uint64_t>(hi24) << 32u);
    }
    if (trit_out) {
        *trit_out = tmod;
    }
    return true;
}

// Involutory bitwise XOR particle delta primitive (A ^ B ^ B == A)
inline Particle16 particle_xor(const Particle16& a, const Particle16& b) {
    return Particle16{a.c0 ^ b.c0, a.c1 ^ b.c1, a.c2 ^ b.c2, a.c3 ^ b.c3};
}

inline void particle_xor_inplace(Particle16& dst, const Particle16& delta) {
    dst.c0 ^= delta.c0;
    dst.c1 ^= delta.c1;
    dst.c2 ^= delta.c2;
    dst.c3 ^= delta.c3;
}

// Orthonormal 32-point Fast Walsh-Hadamard Transform (self-inverse, AVX2+FMA + unrolled fallback)
inline void fwht32_scalar(float v[32]) {
    const float inv_sqrt32 = 0.17677669529663688f;
    for (int i = 0; i < 32; i += 2) {
        float a = v[i], b = v[i + 1];
        v[i] = a + b; v[i + 1] = a - b;
    }
    for (int i = 0; i < 32; i += 4) {
        float a0 = v[i], a1 = v[i + 1], b0 = v[i + 2], b1 = v[i + 3];
        v[i] = a0 + b0; v[i + 2] = a0 - b0;
        v[i + 1] = a1 + b1; v[i + 3] = a1 - b1;
    }
    for (int i = 0; i < 32; i += 8) {
        for (int j = 0; j < 4; ++j) {
            float a = v[i + j], b = v[i + j + 4];
            v[i + j] = a + b; v[i + j + 4] = a - b;
        }
    }
    for (int i = 0; i < 32; i += 16) {
        for (int j = 0; j < 8; ++j) {
            float a = v[i + j], b = v[i + j + 8];
            v[i + j] = a + b; v[i + j + 8] = a - b;
        }
    }
    for (int i = 0; i < 16; ++i) {
        float a = v[i], b = v[i + 16];
        v[i] = (a + b) * inv_sqrt32;
        v[i + 16] = (a - b) * inv_sqrt32;
    }
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static __attribute__((noinline, target("avx2,fma"))) void fwht32_avx2(float v[32]) {
    const __m256 s1 = _mm256_setr_ps(1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f, 1.0f, -1.0f);
    const __m256 s2 = _mm256_setr_ps(1.0f, 1.0f, -1.0f, -1.0f, 1.0f, 1.0f, -1.0f, -1.0f);
    const __m256 s3 = _mm256_setr_ps(1.0f, 1.0f, 1.0f, 1.0f, -1.0f, -1.0f, -1.0f, -1.0f);
    const __m256 inv_s = _mm256_set1_ps(0.17677669529663688f);
    __m256 r0 = _mm256_loadu_ps(v + 0);
    __m256 r1 = _mm256_loadu_ps(v + 8);
    __m256 r2 = _mm256_loadu_ps(v + 16);
    __m256 r3 = _mm256_loadu_ps(v + 24);
    r0 = _mm256_fmadd_ps(r0, s1, _mm256_permute_ps(r0, 0xB1));
    r1 = _mm256_fmadd_ps(r1, s1, _mm256_permute_ps(r1, 0xB1));
    r2 = _mm256_fmadd_ps(r2, s1, _mm256_permute_ps(r2, 0xB1));
    r3 = _mm256_fmadd_ps(r3, s1, _mm256_permute_ps(r3, 0xB1));
    r0 = _mm256_fmadd_ps(r0, s2, _mm256_permute_ps(r0, 0x4E));
    r1 = _mm256_fmadd_ps(r1, s2, _mm256_permute_ps(r1, 0x4E));
    r2 = _mm256_fmadd_ps(r2, s2, _mm256_permute_ps(r2, 0x4E));
    r3 = _mm256_fmadd_ps(r3, s2, _mm256_permute_ps(r3, 0x4E));
    r0 = _mm256_fmadd_ps(r0, s3, _mm256_permute2f128_ps(r0, r0, 0x01));
    r1 = _mm256_fmadd_ps(r1, s3, _mm256_permute2f128_ps(r1, r1, 0x01));
    r2 = _mm256_fmadd_ps(r2, s3, _mm256_permute2f128_ps(r2, r2, 0x01));
    r3 = _mm256_fmadd_ps(r3, s3, _mm256_permute2f128_ps(r3, r3, 0x01));
    __m256 t0 = _mm256_add_ps(r0, r1);
    __m256 t1 = _mm256_sub_ps(r0, r1);
    __m256 t2 = _mm256_add_ps(r2, r3);
    __m256 t3 = _mm256_sub_ps(r2, r3);
    _mm256_storeu_ps(v + 0,  _mm256_mul_ps(_mm256_add_ps(t0, t2), inv_s));
    _mm256_storeu_ps(v + 8,  _mm256_mul_ps(_mm256_add_ps(t1, t3), inv_s));
    _mm256_storeu_ps(v + 16, _mm256_mul_ps(_mm256_sub_ps(t0, t2), inv_s));
    _mm256_storeu_ps(v + 24, _mm256_mul_ps(_mm256_sub_ps(t1, t3), inv_s));
}
#endif

inline void fwht32(float v[32]) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma")) {
        fwht32_avx2(v);
        return;
    }
#endif
    fwht32_scalar(v);
}

inline uint32_t ocpi_sign_mask32(uint32_t blk) {
    uint32_t x = (blk * 0x9E3779B9u) ^ 0xA5A5A5A5u;
    x ^= x >> 16u;
    x *= 0x85EBCA6Bu;
    x ^= x >> 13u;
    x *= 0xC2B2AE35u;
    x ^= x >> 16u;
    return x;
}

inline void pack_q32_f32scale(const int q[32], uint32_t scale_bits, uint64_t b[4]) {
    b[0] = static_cast<uint64_t>(scale_bits & 3u) << 54u;
    b[1] = static_cast<uint64_t>((scale_bits >> 2u) & 3u) << 54u;
    b[2] = static_cast<uint64_t>((scale_bits >> 4u) & 3u) << 54u;
    b[3] = static_cast<uint64_t>((scale_bits >> 6u) & 0x3FFFFFFu) << 30u;
    for (int i = 0; i < 9; ++i) {
        b[0] |= static_cast<uint64_t>(static_cast<uint32_t>(q[i] + 32)) << (6 * i);
    }
    for (int i = 0; i < 9; ++i) {
        b[1] |= static_cast<uint64_t>(static_cast<uint32_t>(q[9 + i] + 32)) << (6 * i);
    }
    for (int i = 0; i < 9; ++i) {
        b[2] |= static_cast<uint64_t>(static_cast<uint32_t>(q[18 + i] + 32)) << (6 * i);
    }
    for (int i = 0; i < 5; ++i) {
        b[3] |= static_cast<uint64_t>(static_cast<uint32_t>(q[27 + i] + 32)) << (6 * i);
    }
}

inline void unpack_add_q32_f32scale(const uint64_t b[4], float v[32]) {
    uint32_t sb = static_cast<uint32_t>((b[0] >> 54u) & 3u) |
                  (static_cast<uint32_t>((b[1] >> 54u) & 3u) << 2u) |
                  (static_cast<uint32_t>((b[2] >> 54u) & 3u) << 4u) |
                  (static_cast<uint32_t>((b[3] >> 30u) & 0x3FFFFFFu) << 6u);
    float d = u32_to_f32(sb);
    for (int i = 0; i < 9; ++i) {
        v[i]      += static_cast<float>(static_cast<int>((b[0] >> (6 * i)) & 63u) - 32) * d;
    }
    for (int i = 0; i < 9; ++i) {
        v[9 + i]  += static_cast<float>(static_cast<int>((b[1] >> (6 * i)) & 63u) - 32) * d;
    }
    for (int i = 0; i < 9; ++i) {
        v[18 + i] += static_cast<float>(static_cast<int>((b[2] >> (6 * i)) & 63u) - 32) * d;
    }
    for (int i = 0; i < 5; ++i) {
        v[27 + i] += static_cast<float>(static_cast<int>((b[3] >> (6 * i)) & 63u) - 32) * d;
    }
}

// Seal 32 float32 values into N4 Full-H32 Dual-Slab (Outer 1.00x Scout + Inner 2.00x Master)
inline void n4_seal_block32(const float w32[32], uint32_t blk, uint32_t prov,
                            uint32_t epoch, uint32_t mac_key,
                            Particle16 po[4], Particle16 pi[4]) {
    uint32_t smask = ocpi_sign_mask32(blk);
    float v[32];
    for (int i = 0; i < 32; ++i) {
        v[i] = w32[i] * (((smask >> i) & 1u) ? -1.0f : 1.0f);
    }
    fwht32(v);

    float vmax = 0.0f;
    for (int i = 0; i < 32; ++i) {
        float av = std::fabs(v[i]);
        if (av > vmax) {
            vmax = av;
        }
    }
    float d1 = vmax / 31.0f;
    float inv_d1 = (d1 > 1e-30f) ? (1.0f / d1) : 0.0f;
    int q1[32], q2[32];
    float resid[32];
    for (int i = 0; i < 32; ++i) {
        q1[i] = clamp_i32(static_cast<int>(std::rintf(v[i] * inv_d1)), -31, 31);
        resid[i] = v[i] - static_cast<float>(q1[i]) * d1;
    }
    float rmax = 0.0f;
    for (int i = 0; i < 32; ++i) {
        float ar = std::fabs(resid[i]);
        if (ar > rmax) {
            rmax = ar;
        }
    }
    float d2 = rmax / 31.0f;
    float inv_d2 = (d2 > 1e-30f) ? (1.0f / d2) : 0.0f;
    for (int i = 0; i < 32; ++i) {
        q2[i] = clamp_i32(static_cast<int>(std::rintf(resid[i] * inv_d2)), -31, 31);
    }

    uint64_t b[4], rb[4];
    pack_q32_f32scale(q1, f32_to_u32(d1), b);
    pack_q32_f32scale(q2, f32_to_u32(d2), rb);

    uint32_t e = epoch % 27u;
    uint32_t tr_o[4] = {prov % 3u, e % 3u, (e / 3u) % 3u, (e / 9u) % 3u};
    uint32_t gp = blk * 4u;
    for (int k = 0; k < 4; ++k) {
        po[k] = pass_h_encode(b[k], tr_o[k], gp + static_cast<uint32_t>(k), mac_key);
        pi[k] = pass_h_encode(rb[k], prov % 3u, gp + static_cast<uint32_t>(k), mac_key ^ 0x3C3C3C3Cu);
    }
}

// Decode N4 Full-H32 block (pi == nullptr -> 1.00x Scout; pi != nullptr -> 2.00x Master)
// Returns count of MAC32 verification failures (0 == clean).
inline uint32_t n4_decode_block32(const Particle16 po[4], const Particle16* pi,
                                  uint32_t blk, uint32_t mac_key,
                                  float out32[32], uint32_t* prov_out = nullptr) {
    uint32_t gp = blk * 4u;
    uint32_t bad = 0u;
    uint32_t tr = 0u;
    uint64_t b[4] = {0, 0, 0, 0};
    for (int k = 0; k < 4; ++k) {
        if (!pass_h_decode(po[k], gp + static_cast<uint32_t>(k), mac_key,
                           &b[k], (k == 0) ? &tr : nullptr)) {
            bad++;
        }
    }
    if (prov_out) {
        *prov_out = tr;
    }
    float v[32] = {0.0f};
    unpack_add_q32_f32scale(b, v);
    if (pi != nullptr) {
        uint64_t rb[4] = {0, 0, 0, 0};
        for (int k = 0; k < 4; ++k) {
            if (!pass_h_decode(pi[k], gp + static_cast<uint32_t>(k), mac_key ^ 0x3C3C3C3Cu,
                               &rb[k], nullptr)) {
                bad++;
            }
        }
        unpack_add_q32_f32scale(rb, v);
    }
    fwht32(v);
    uint32_t smask = ocpi_sign_mask32(blk);
    for (int i = 0; i < 32; ++i) {
        out32[i] = v[i] * (((smask >> i) & 1u) ? -1.0f : 1.0f);
    }
    return bad;
}

// 2D Hilbert curve index for cache/GPU-local 8x8 tile ordering (side must be power of 2)
inline uint32_t xy_to_hilbert(uint32_t side, uint32_t x, uint32_t y) {
    uint32_t d = 0u;
    for (uint32_t s = side >> 1u; s > 0u; s >>= 1u) {
        uint32_t rx = (x & s) ? 1u : 0u;
        uint32_t ry = (y & s) ? 1u : 0u;
        d += s * s * ((3u * rx) ^ ry);
        if (ry == 0u) {
            if (rx == 1u) {
                x = (side - 1u) - x;
                y = (side - 1u) - y;
            }
            uint32_t tmp = x;
            x = y;
            y = tmp;
        }
    }
    return d;
}

// ----------------------------------------------------------------------------
// Engine 1: Tiled 8x8 N4 + N2 XOR Dirty-Tile Desktop Compositor (`frac compositor`)
// ----------------------------------------------------------------------------
struct CompositorConfig {
    int         width               = 256;
    int         height              = 144;
    int         frames              = 12;
    int         tile_px             = 8;
    float       dirty_thresh        = 0.0012f;
    float       scout_motion_thresh = 0.251f;
    uint64_t    seed                = 0x50F75A2EC0492026ULL;
    std::string status_json_path;   // Optional live status JSON for SoftspaceIndicator.qml
    std::string ppm_out_path;       // Optional P6 PPM preview frame (written after RAM audit)
    std::string active_skill        = "compositor";
    uint32_t    snapshot_idx        = 0u;
};

struct CompositorResult {
    bool        ok                      = false;
    int         width                   = 0;
    int         height                  = 0;
    int         frames                  = 0;
    int         tile_px                 = 8;
    uint32_t    tiles_x                 = 0u;
    uint32_t    tiles_y                 = 0u;
    uint32_t    total_tiles             = 0u;
    uint64_t    dirty_tiles_total       = 0ULL;
    uint64_t    scout_tiles_total       = 0ULL;
    uint64_t    master_tiles_total      = 0ULL;
    uint64_t    raw_bytes_total         = 0ULL;
    uint64_t    transmitted_bytes_total = 0ULL;
    double      bandwidth_reduction     = 0.0;
    double      psnr_db                 = 0.0;
    double      elapsed_ms              = 0.0;
    double      fps                     = 0.0;
    uint32_t    mac_errors              = 0u;
    uint32_t    xor_rollback_errors     = 0u;
    bool        negative_control_caught = false;
    uint64_t    disk_bytes_delta        = 0ULL;
    std::string stream_sha256;
    std::string merkle_root;
    std::string ppm_out_path;
    std::string status_json_path;
};

// ----------------------------------------------------------------------------
// Engine 2: Fast 1080p Pure-Softspace Orbital Video Engine (`frac video`)
// ----------------------------------------------------------------------------
struct VideoRenderConfig {
    int         width            = 1920;
    int         height           = 1080;
    int         frames           = 180;
    int         fps              = 30;
    int         trails           = 12000;
    int         ipr_rounds       = 10000;
    uint64_t    seed             = 0x1080DE5E4E2D2026ULL;
    std::string out_mp4_path;      // Optional MP4 via direct raw rgb24 pipe to ffmpeg (0 temp files)
    std::string ppm_preview_path;  // Optional single P6 PPM preview frame
    std::string status_json_path;  // Optional live status JSON for SoftspaceIndicator.qml
};

struct VideoRenderResult {
    bool               ok                      = false;
    int                width                   = 0;
    int                height                  = 0;
    int                frames                  = 0;
    int                fps_target              = 30;
    int                trails                  = 0;
    int                points_per_frame        = 0;
    uint32_t           ipr_rounds_executed     = 0u;
    uint32_t           pass_h_particles_sealed = 0u;
    std::array<int, 5> shell_n_turns{};
    int                swirl_turns             = 0;
    int                trail_step              = 0;
    double             ipr_10k_ms              = 0.0;
    double             g1_gate_ms              = 0.0;
    double             render_ms               = 0.0;
    double             total_ms                = 0.0;
    double             render_fps              = 0.0;
    double             n4_snr_db               = 0.0;
    double             scout_snr_db            = 0.0;
    double             oklab_min_de            = 0.0;
    uint32_t           g1_closure_errors       = 0u;
    uint32_t           g1_uncompute_errors     = 0u;
    double             restore_abs_err         = 0.0;
    uint32_t           mac_errors              = 0u;
    bool               negative_control_caught = false;
    uint64_t           ipr_disk_bytes_delta    = 0ULL;
    uint64_t           g1_disk_bytes_delta     = 0ULL;
    uint64_t           disk_bytes_delta        = 0ULL;
    bool               ffmpeg_piped            = false;
    bool               mp4_written             = false;
    std::string        out_mp4_path;
    std::string        stream_sha256;
};

CompositorResult run_compositor_benchmark(const CompositorConfig& cfg);
VideoRenderResult run_pure_softspace_video_render(const VideoRenderConfig& cfg);

std::string compositor_result_to_json(const CompositorResult& r);
std::string video_result_to_json(const VideoRenderResult& r);

} // namespace compositor
} // namespace frac

#endif // FRAC_COMPOSITOR_H
