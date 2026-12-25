#ifndef GLEAN_SAID
#define GLEAN_SAID
#include <stddef.h>
#include <stdint.h>
/* with GLEAN_TRUE every number the theorem asks for is looked at, and at the end it says how many were not so */
#ifdef GLEAN_TRUE
#include <stdio.h>
static int64_t glean_asked, glean_wrong;
#define glean_true(c) ((void)(glean_asked++, glean_wrong += !(c)))
static __attribute__((destructor)) void glean_says(void) { fprintf(stderr, "%lld numbers were asked for and %lld of them were wrong\n", (long long)glean_asked, (long long)glean_wrong); }
static inline __attribute__((unused)) uint64_t glean_sum(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p; uint64_t h = 1469598103934665603u;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211u;
    return h;
}
#else
#define glean_true(c) ((void)0)
#endif
/* v + e in the m numbers from lo on, for a v that is one of them */
static inline __attribute__((unused)) int32_t glean_round(int32_t v, int32_t e, int32_t lo, int32_t m) {
    v += e % m; v -= m & -(v >= lo + m); v += m & -(v < lo);
    return v;
}
static inline __attribute__((unused)) int64_t glean_rest(int64_t a, int64_t m) { const int64_t r = a % m; return r < 0 ? r + m : r; }
/* numbers with thirty-two bits after the point. the product and the quotient are worked out on twice the width, so nothing is rounded but the last bit */
static inline __attribute__((unused)) int64_t glean_mulq(int64_t a, int64_t b) { return (int64_t)(((__int128)a * b) >> 32); }
static inline __attribute__((unused)) uint64_t glean_div128(uint64_t hi, uint64_t lo, uint64_t d) {
#if defined(__x86_64__)
    uint64_t q, r; __asm__("divq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "r"(d) : "cc"); (void)r; return q;
#else
    return (uint64_t)((((unsigned __int128)hi << 64) | lo) / d);
#endif
}
static inline __attribute__((unused)) int64_t glean_divq(int64_t a, int64_t b) {
    const uint64_t ua = a < 0 ? 0 - (uint64_t)a : (uint64_t)a, ub = b < 0 ? 0 - (uint64_t)b : (uint64_t)b, most = UINT64_MAX >> 1;
    if (b == 0) return 0;
    uint64_t q = (ua >> 32) >= ub ? most : glean_div128(ua >> 32, ua << 32, ub);
    if (q > most) q = most;
    return (a < 0) != (b < 0) ? -(int64_t)q : (int64_t)q;
}
/* the largest number whose square is not more than n, for n under 2^126. the machine is asked for a first guess and no more:
   the guess is brought home on whole numbers, so the answer is the same on every machine */
static inline __attribute__((unused)) uint64_t glean_root128(unsigned __int128 n) {
    const uint64_t hi = (uint64_t)(n >> 64);
    int s = hi ? 64 - __builtin_clzll(hi) : 0;
    if (n == 0) return 0;
    s += s & 1;
    uint64_t r = (uint64_t)__builtin_sqrt((double)(uint64_t)(n >> s)) << (s / 2);
    if (r == 0) r = 1;
    if (s && hi < r) r = (r + glean_div128(hi, (uint64_t)n, r)) / 2;
    while ((unsigned __int128)r * r > n) r--;
    while ((unsigned __int128)(r + 1) * (r + 1) <= n) r++;
    return r;
}
static inline __attribute__((unused)) int64_t glean_sqrtq(int64_t a) { return a <= 0 ? 0 : (int64_t)glean_root128((unsigned __int128)(uint64_t)a << 32); }
/* the long side of a corner, and the root of a product: both squares are kept whole on twice the width, so small numbers lose nothing */
static inline __attribute__((unused)) int64_t glean_hypq(int64_t a, int64_t b) {
    const uint64_t x = a < 0 ? 0 - (uint64_t)a : (uint64_t)a, y = b < 0 ? 0 - (uint64_t)b : (uint64_t)b;
    if ((x | y) >> 62) return (int64_t)glean_root128((unsigned __int128)(x >> 1) * (x >> 1) + (unsigned __int128)(y >> 1) * (y >> 1)) * 2;
    return (int64_t)glean_root128((unsigned __int128)x * x + (unsigned __int128)y * y);
}
static inline __attribute__((unused)) int64_t glean_rootq(int64_t a, int64_t b) {
    if (a == 0 || b == 0 || (a < 0) != (b < 0)) return 0;
    return (int64_t)glean_root128((unsigned __int128)(a < 0 ? 0 - (uint64_t)a : (uint64_t)a) * (b < 0 ? 0 - (uint64_t)b : (uint64_t)b));
}
static inline __attribute__((unused)) int64_t glean_log2q(int64_t a) {
    if (a <= 0) return -(INT64_C(64) << 32);
    const int e = 63 - __builtin_clzll((uint64_t)a);
    int64_t r = (int64_t)(e - 32) * (INT64_C(1) << 32);
    uint64_t m = e >= 32 ? (uint64_t)a >> (e - 32) : (uint64_t)a << (32 - e);
    for (int i = 31; i >= 12; i--) { m = (uint64_t)(((unsigned __int128)m * m) >> 32); if (m >= (UINT64_C(2) << 32)) { m >>= 1; r |= INT64_C(1) << i; } }
    return r;
}
/* numbers the way a machine holds them. a single is its thirty-two bits with the sign carried up, a double is its sixty-four, and what
   is no number has one pattern. each word is the one answer the standard names, so any two machines say the same */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#elif defined(__GNUC__)
#pragma GCC optimize("fp-contract=off")
#endif
static inline __attribute__((unused)) float glean_f(int64_t a) { union { uint32_t u; float f; } c; c.u = (uint32_t)a; return c.f; }
static inline __attribute__((unused)) double glean_d(int64_t a) { union { uint64_t u; double f; } c; c.u = (uint64_t)a; return c.f; }
static inline __attribute__((unused)) int64_t glean_fb(float f) { union { uint32_t u; float f; } c; c.f = f; return f != f ? INT64_C(0x7fc00000) : (int64_t)(int32_t)c.u; }
static inline __attribute__((unused)) int64_t glean_db(double f) { union { uint64_t u; double f; } c; c.f = f; return f != f ? INT64_C(0x7ff8000000000000) : (int64_t)c.u; }
#define GLEAN_FLOAT(n, T, get, e) static inline __attribute__((unused)) int64_t glean_##n(int64_t a, int64_t b) { const T x = get(a), y = get(b); return e; }
GLEAN_FLOAT(addf, float, glean_f, glean_fb(x + y)) GLEAN_FLOAT(subf, float, glean_f, glean_fb(x - y)) GLEAN_FLOAT(mulf, float, glean_f, glean_fb(x * y)) GLEAN_FLOAT(divf, float, glean_f, glean_fb(x / y))
GLEAN_FLOAT(remf, float, glean_f, glean_fb(__builtin_fmodf(x, y))) GLEAN_FLOAT(cmpf, float, glean_f, x < y ? -1 : x > y ? 1 : x == y ? 0 : 2)
GLEAN_FLOAT(addd, double, glean_d, glean_db(x + y)) GLEAN_FLOAT(subd, double, glean_d, glean_db(x - y)) GLEAN_FLOAT(muld, double, glean_d, glean_db(x * y)) GLEAN_FLOAT(divd, double, glean_d, glean_db(x / y))
GLEAN_FLOAT(remd, double, glean_d, glean_db(__builtin_fmod(x, y))) GLEAN_FLOAT(cmpd, double, glean_d, x < y ? -1 : x > y ? 1 : x == y ? 0 : 2)
static inline __attribute__((unused)) int64_t glean_fmaf(int64_t a, int64_t b, int64_t c) { return glean_fb(__builtin_fmaf(glean_f(a), glean_f(b), glean_f(c))); }
static inline __attribute__((unused)) int64_t glean_fmad(int64_t a, int64_t b, int64_t c) { return glean_db(__builtin_fma(glean_d(a), glean_d(b), glean_d(c))); }
static inline __attribute__((unused)) int64_t glean_sqrtd(int64_t a) { return glean_db(__builtin_sqrt(glean_d(a))); }
static inline __attribute__((unused)) int64_t glean_ftod(int64_t a) { return glean_db((double)glean_f(a)); }
static inline __attribute__((unused)) int64_t glean_dtof(int64_t a) { return glean_fb((float)glean_d(a)); }
static inline __attribute__((unused)) int64_t glean_itof(int64_t a) { return glean_fb((float)(int32_t)a); }
static inline __attribute__((unused)) int64_t glean_ltof(int64_t a) { return glean_fb((float)a); }
static inline __attribute__((unused)) int64_t glean_itod(int64_t a) { return glean_db((double)(int32_t)a); }
static inline __attribute__((unused)) int64_t glean_ltod(int64_t a) { return glean_db((double)a); }
/* a whole number from one with a fraction: toward nothing, held at both ends, and nothing for what is no number */
static inline __attribute__((unused)) int64_t glean_ftoi(int64_t a) { const float x = glean_f(a); return x != x ? 0 : x >= 2147483648.0f ? INT32_MAX : x <= -2147483648.0f ? INT32_MIN : (int32_t)x; }
static inline __attribute__((unused)) int64_t glean_ftol(int64_t a) { const float x = glean_f(a); return x != x ? 0 : x >= 9223372036854775808.0f ? INT64_MAX : x <= -9223372036854775808.0f ? INT64_MIN : (int64_t)x; }
static inline __attribute__((unused)) int64_t glean_dtoi(int64_t a) { const double x = glean_d(a); return x != x ? 0 : x >= 2147483648.0 ? INT32_MAX : x <= -2147483648.0 ? INT32_MIN : (int32_t)x; }
static inline __attribute__((unused)) int64_t glean_dtol(int64_t a) { const double x = glean_d(a); return x != x ? 0 : x >= 9223372036854775808.0 ? INT64_MAX : x <= -9223372036854775808.0 ? INT64_MIN : (int64_t)x; }
/* a whole number of sixty-four bits, carried around at the ends: a sum, a difference, a product, and its bits moved up or down with nothing brought in */
static inline __attribute__((unused)) int64_t glean_addl(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }
static inline __attribute__((unused)) int64_t glean_subl(int64_t a, int64_t b) { return (int64_t)((uint64_t)a - (uint64_t)b); }
static inline __attribute__((unused)) int64_t glean_mull(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }
static inline __attribute__((unused)) int64_t glean_shll(int64_t a, int64_t s) { return (int64_t)((uint64_t)a << (s & 63)); }
static inline __attribute__((unused)) int64_t glean_shrl(int64_t a, int64_t s) { return (int64_t)((uint64_t)a >> (s & 63)); }
#define GLEAN_SWAP(T, a, b) do { const T s_ = (a); (a) = (b); (b) = s_; } while (0)
/* a mod m and b mod n change places */
#define GLEAN_TRADE(A, a, m, B, b, n) do { \
    const int64_t m_ = (m), n_ = (n), a_ = (a), b_ = (b); int64_t p_, q_; \
    glean_true(m_ > 0 && n_ > 0); \
    const int64_t r_ = glean_rest(a_, m_), s_ = glean_rest(b_, n_); \
    glean_true(!__builtin_mul_overflow((a_ - r_) / m_, n_, &p_) && !__builtin_add_overflow(p_, s_, &p_) && p_ == (A)p_); \
    glean_true(!__builtin_mul_overflow((b_ - s_) / n_, m_, &q_) && !__builtin_add_overflow(q_, r_, &q_) && q_ == (B)q_); \
    p_ = (a_ - r_) / m_ * n_ + s_; q_ = (b_ - s_) / n_ * m_ + r_; \
    (a) = (A)p_; (b) = (B)q_; } while (0)
#endif
typedef struct frac_n4 {
    uint64_t b[4];
    int32_t q[32];
    uint32_t scale[1];
    uint32_t pad[1];
} frac_n4;
_Static_assert(sizeof(frac_n4) == sizeof(uint64_t) * (4) + sizeof(int32_t) * (32) + sizeof(uint32_t) * (1) + sizeof(uint32_t) * (1), "every byte is a register's");
static void n4_pack_q32(frac_n4 *w) {
    w->b[0] = (uint64_t)((uint64_t)w->b[0] ^ (uint64_t)(glean_shll((w->scale[0] & 3), 54)));
    w->b[1] = (uint64_t)((uint64_t)w->b[1] ^ (uint64_t)(glean_shll(((w->scale[0] >> 2) & 3), 54)));
    w->b[2] = (uint64_t)((uint64_t)w->b[2] ^ (uint64_t)(glean_shll(((w->scale[0] >> 4) & 3), 54)));
    w->b[3] = (uint64_t)((uint64_t)w->b[3] ^ (uint64_t)(glean_shll(((w->scale[0] >> 6) & 67108863), 30)));
    for (int32_t i = 0, end0 = (int32_t)(9); i < end0; i++) {
        w->b[0] = (uint64_t)((uint64_t)w->b[0] ^ (uint64_t)(glean_shll(((w->q[i] + 32) & 63), (6 * i))));
        w->b[1] = (uint64_t)((uint64_t)w->b[1] ^ (uint64_t)(glean_shll(((w->q[(9 + i)] + 32) & 63), (6 * i))));
        w->b[2] = (uint64_t)((uint64_t)w->b[2] ^ (uint64_t)(glean_shll(((w->q[(18 + i)] + 32) & 63), (6 * i))));
    }
    for (int32_t i = 0, end0 = (int32_t)(5); i < end0; i++) {
        w->b[3] = (uint64_t)((uint64_t)w->b[3] ^ (uint64_t)(glean_shll(((w->q[(27 + i)] + 32) & 63), (6 * i))));
    }
    w->scale[0] = (uint32_t)((uint32_t)w->scale[0] ^ (uint32_t)(((((glean_shrl(w->b[0], 54) & 3) | ((glean_shrl(w->b[1], 54) & 3) << 2)) | ((glean_shrl(w->b[2], 54) & 3) << 4)) | ((glean_shrl(w->b[3], 30) & 67108863) << 6))));
    for (int32_t i = 0, end0 = (int32_t)(9); i < end0; i++) {
        w->q[i] = (int32_t)((uint32_t)w->q[i] - (uint32_t)(((glean_shrl(w->b[0], (6 * i)) & 63) - 32)));
        w->q[(9 + i)] = (int32_t)((uint32_t)w->q[(9 + i)] - (uint32_t)(((glean_shrl(w->b[1], (6 * i)) & 63) - 32)));
        w->q[(18 + i)] = (int32_t)((uint32_t)w->q[(18 + i)] - (uint32_t)(((glean_shrl(w->b[2], (6 * i)) & 63) - 32)));
    }
    for (int32_t i = 0, end0 = (int32_t)(5); i < end0; i++) {
        w->q[(27 + i)] = (int32_t)((uint32_t)w->q[(27 + i)] - (uint32_t)(((glean_shrl(w->b[3], (6 * i)) & 63) - 32)));
    }
}
static void n4_pack_q32_back(frac_n4 *w) {
    for (int32_t i = (int32_t)(5); i-- > 0;) {
        w->q[(27 + i)] = (int32_t)((uint32_t)w->q[(27 + i)] + (uint32_t)(((glean_shrl(w->b[3], (6 * i)) & 63) - 32)));
    }
    for (int32_t i = (int32_t)(9); i-- > 0;) {
        w->q[(18 + i)] = (int32_t)((uint32_t)w->q[(18 + i)] + (uint32_t)(((glean_shrl(w->b[2], (6 * i)) & 63) - 32)));
        w->q[(9 + i)] = (int32_t)((uint32_t)w->q[(9 + i)] + (uint32_t)(((glean_shrl(w->b[1], (6 * i)) & 63) - 32)));
        w->q[i] = (int32_t)((uint32_t)w->q[i] + (uint32_t)(((glean_shrl(w->b[0], (6 * i)) & 63) - 32)));
    }
    w->scale[0] = (uint32_t)((uint32_t)w->scale[0] ^ (uint32_t)(((((glean_shrl(w->b[0], 54) & 3) | ((glean_shrl(w->b[1], 54) & 3) << 2)) | ((glean_shrl(w->b[2], 54) & 3) << 4)) | ((glean_shrl(w->b[3], 30) & 67108863) << 6))));
    for (int32_t i = (int32_t)(5); i-- > 0;) {
        w->b[3] = (uint64_t)((uint64_t)w->b[3] ^ (uint64_t)(glean_shll(((w->q[(27 + i)] + 32) & 63), (6 * i))));
    }
    for (int32_t i = (int32_t)(9); i-- > 0;) {
        w->b[2] = (uint64_t)((uint64_t)w->b[2] ^ (uint64_t)(glean_shll(((w->q[(18 + i)] + 32) & 63), (6 * i))));
        w->b[1] = (uint64_t)((uint64_t)w->b[1] ^ (uint64_t)(glean_shll(((w->q[(9 + i)] + 32) & 63), (6 * i))));
        w->b[0] = (uint64_t)((uint64_t)w->b[0] ^ (uint64_t)(glean_shll(((w->q[i] + 32) & 63), (6 * i))));
    }
    w->b[3] = (uint64_t)((uint64_t)w->b[3] ^ (uint64_t)(glean_shll(((w->scale[0] >> 6) & 67108863), 30)));
    w->b[2] = (uint64_t)((uint64_t)w->b[2] ^ (uint64_t)(glean_shll(((w->scale[0] >> 4) & 3), 54)));
    w->b[1] = (uint64_t)((uint64_t)w->b[1] ^ (uint64_t)(glean_shll(((w->scale[0] >> 2) & 3), 54)));
    w->b[0] = (uint64_t)((uint64_t)w->b[0] ^ (uint64_t)(glean_shll((w->scale[0] & 3), 54)));
}
