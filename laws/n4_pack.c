#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "n4_pack.inc"
#include "../frac/include/frac_n4_slab.h"

static uint64_t fnv64(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (v >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return h;
}

int main(void) {
    uint64_t digest = 1469598103934665603ULL;
    uint64_t rng = 0x465241434e343031ULL;

    for (int trial = 0; trial < 1024; trial++) {
        int q[32];
        frac_n4 w;
        memset(&w, 0, sizeof(w));
        for (int i = 0; i < 32; i++) {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            q[i] = (int)((rng >> 58) & 63u) - 32;
            w.q[i] = q[i];
        }
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        const uint32_t scale_bits = 0x3b000000u | ((uint32_t)(rng >> 40) & 0x00ffffffu);
        w.scale[0] = scale_bits;
        const frac_n4 orig = w;

        uint64_t ref_b[4];
        frac_n4_pack_q32(q, scale_bits, ref_b);
        n4_pack_q32(&w);
        if (w.scale[0] != 0u) return 1;
        for (int i = 0; i < 32; i++) if (w.q[i] != 0) return 2;
        for (int k = 0; k < 4; k++) {
            if (w.b[k] != ref_b[k]) {
                fprintf(stderr, "pack mismatch trial=%d k=%d\n", trial, k);
                return 3;
            }
            digest = fnv64(digest, w.b[k]);
        }

        n4_pack_q32_back(&w);
        if (memcmp(&w, &orig, sizeof(w)) != 0) {
            fprintf(stderr, "unpack mismatch trial=%d\n", trial);
            return 4;
        }
    }

    printf("%zu bytes, 1024 frac n4_pack_q32 vectors, %016" PRIx64 ", returned\n",
           sizeof(frac_n4), digest);
    return 0;
}
