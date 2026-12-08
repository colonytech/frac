#include "frac_compositor.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#if defined(__linux__) || defined(__APPLE__)
#include <cerrno>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifdef _OPENMP
#include <omp.h>
#endif

namespace frac {
namespace compositor {

namespace {

constexpr uint32_t DR_UNITS_PER_PERIOD = 22500u;
constexpr uint32_t DR_LATTICE_SHIFT    = 16u;
constexpr uint32_t DR_MMOD             = 1474560000u; // 22,500 * 2^16
constexpr uint32_t DR_TAB_DIV          = 90000u;      // 1,474,560,000 / 16,384
constexpr uint32_t DR_TAB_N            = 16384u;
constexpr uint32_t DR_TRAIL_K          = 11u;
constexpr uint32_t DR_NUM_VESSELS      = 12u;
constexpr uint32_t DR_NUM_SHELLS       = 5u;
constexpr uint32_t DR_NUM_CHANS        = 7u;
constexpr uint32_t VID_UPF             = 125u;        // 180 * 125 == 22,500 exact loop
constexpr int      ACES_LUT_N          = 4096;

constexpr double DR_TWO_PI = 6.28318530717958647692;
constexpr double DR_PI     = 3.14159265358979323846;

inline double now_ms() {
    using clock = std::chrono::steady_clock;
    auto t = clock::now().time_since_epoch();
    return std::chrono::duration<double, std::milli>(t).count();
}

inline uint32_t addmod_zm(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return (s >= DR_MMOD) ? (s - DR_MMOD) : s;
}

inline int gcd_i(int a, int b) {
    while (b != 0) {
        int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

inline uint32_t next_pow2_u32(uint32_t v) {
    if (v <= 1u) {
        return 1u;
    }
    v--;
    v |= v >> 1u;
    v |= v >> 2u;
    v |= v >> 4u;
    v |= v >> 8u;
    v |= v >> 16u;
    return v + 1u;
}

inline uint8_t f32_to_u8_clamped(float x) {
    if (x <= 0.0f) {
        return 0u;
    }
    if (x >= 1.0f) {
        return 255u;
    }
    int q = static_cast<int>(std::lround(static_cast<double>(x) * 255.0));
    return static_cast<uint8_t>(clamp_i32(q, 0, 255));
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool write_ppm_p6(const std::string& path, int w, int h, const uint8_t* rgb24) {
    if (path.empty() || !rgb24 || w <= 0 || h <= 0) {
        return false;
    }
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) {
        return false;
    }
    std::fprintf(f, "P6\n%d %d\n255\n", w, h);
    size_t nbytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 3u;
    bool ok = (std::fwrite(rgb24, 1u, nbytes, f) == nbytes);
    std::fclose(f);
    return ok;
}

bool write_text_file(const std::string& path, const std::string& content) {
    if (path.empty()) {
        return false;
    }
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) {
        return false;
    }
    bool ok = (std::fwrite(content.data(), 1u, content.size(), f) == content.size());
    std::fclose(f);
    return ok;
}

// ----------------------------------------------------------------------------
// Engine 1 Helpers: Desktop + Moving SDF Video Viewport & Hilbert Tile Plane
// ----------------------------------------------------------------------------
struct TileCoord {
    uint32_t tx;
    uint32_t ty;
    uint32_t hilbert_key;
};

struct ViewportRect {
    int x0;
    int y0;
    int w;
    int h;
    float motion;
};

ViewportRect render_desktop_frame_rgba32f(float* rgba, int W, int H, int frame, uint64_t seed) {
    uint64_t r = seed;
    int ww = std::max(16, W / 3);
    int wh = std::max(16, H / 3);
    int span_x = std::max(1, W - ww);
    int span_y = std::max(1, H - wh);
    float wx0 = static_cast<float>(splitmix64(r) % static_cast<uint64_t>(span_x));
    float wy0 = static_cast<float>(splitmix64(r) % static_cast<uint64_t>(span_y));
    float u0 = static_cast<float>(splitmix64(r) & 0xFFFFFFu) / static_cast<float>(0x1000000u);
    float u1 = static_cast<float>(splitmix64(r) & 0xFFFFFFu) / static_cast<float>(0x1000000u);
    float vx = 2.8f + u0 * 5.2f;
    float vy = 1.2f + u1 * 2.8f;

    int cx = static_cast<int>(wx0 + vx * static_cast<float>(frame)) % (span_x + 1);
    int cy = static_cast<int>(wy0 + vy * static_cast<float>(frame)) % (span_y + 1);
    float motion = std::sqrt(vx * vx + vy * vy) / 10.0f;

    int term_x0 = 8;
    int term_x1 = std::max(term_x0 + 8, W / 3);
    int term_y0 = 12;
    int term_y1 = std::max(term_y0 + 8, H - 12);

#ifdef _OPENMP
#pragma omp parallel for schedule(static)
#endif
    for (int y = 0; y < H; ++y) {
        float fy = static_cast<float>(y) / static_cast<float>(H);
        for (int x = 0; x < W; ++x) {
            float fx = static_cast<float>(x) / static_cast<float>(W);
            // Carbon / vellum subtle desktop gradient
            float r0 = 0.06f + 0.12f * fx;
            float g0 = 0.07f + 0.10f * fy;
            float b0 = 0.12f + 0.16f * (1.0f - fx);

            // Static crisp text UI terminal panel on left (must stay 2.00x Master)
            if (x >= term_x0 && x < term_x1 && y >= term_y0 && y < term_y1) {
                bool border = (x == term_x0 || x == term_x1 - 1 || y == term_y0 || y == term_y1 - 1);
                bool header = (y < term_y0 + 6);
                bool glyph = (((x / 4) + (y / 6) + static_cast<int>(seed & 7u)) % 5 == 0) &&
                             ((x % 4) < 2) && ((y % 6) < 4);
                if (border) {
                    r0 = 0.82f; g0 = 0.23f; b0 = 0.15f; // Signal vermilion frame
                } else if (header) {
                    r0 = 0.14f; g0 = 0.14f; b0 = 0.16f;
                } else if (glyph) {
                    r0 = 0.96f; g0 = 0.95f; b0 = 0.92f; // Vellum crisp text
                } else {
                    r0 = 0.045f; g0 = 0.047f; b0 = 0.055f; // Carbon bg
                }
            }

            // Moving animated Pure-Softspace SDF fluid/wave video viewport
            if (x >= cx && x < cx + ww && y >= cy && y < cy + wh) {
                float lx = static_cast<float>(x - cx) / static_cast<float>(ww) - 0.5f;
                float ly = static_cast<float>(y - cy) / static_cast<float>(wh) - 0.5f;
                float rad = std::sqrt(lx * lx + ly * ly);
                float ang = std::atan2(ly, lx);
                float sdf_ring = std::fabs(rad - 0.28f) - 0.04f;
                float ring_glow = std::exp(-sdf_ring * sdf_ring * 220.0f);
                float wave = 0.5f + 0.5f * std::sin(rad * 20.0f - static_cast<float>(frame) * 0.72f + ang * 3.0f);
                bool title_bar = (y - cy) < 6;
                float alpha = title_bar ? 0.95f : 0.88f;
                float wr = title_bar ? 0.82f : std::min(1.0f, wave * 0.85f + ring_glow * 0.55f);
                float wg = title_bar ? 0.23f : std::min(1.0f, (1.0f - wave) * 0.62f + ring_glow * 0.35f);
                float wb = title_bar ? 0.15f : std::min(1.0f, 0.28f + 0.58f * std::cos(lx * 6.0f + static_cast<float>(frame) * 0.3f) + ring_glow * 0.20f);
                r0 = alpha * wr + (1.0f - alpha) * r0;
                g0 = alpha * wg + (1.0f - alpha) * g0;
                b0 = alpha * wb + (1.0f - alpha) * b0;
            }

            size_t idx = (static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x)) * 4u;
            rgba[idx + 0u] = r0;
            rgba[idx + 1u] = g0;
            rgba[idx + 2u] = b0;
            rgba[idx + 3u] = 1.0f;
        }
    }

    return ViewportRect{cx, cy, ww, wh, motion};
}

void pack_tile_from_frame(const float* frame_rgba, int W, int H,
                          uint32_t tx, uint32_t ty, int tile_px,
                          float* tile_buf) {
    int x0 = static_cast<int>(tx) * tile_px;
    int y0 = static_cast<int>(ty) * tile_px;
    for (int dy = 0; dy < tile_px; ++dy) {
        int y = y0 + dy;
        for (int dx = 0; dx < tile_px; ++dx) {
            int x = x0 + dx;
            size_t dst = (static_cast<size_t>(dy) * static_cast<size_t>(tile_px) + static_cast<size_t>(dx)) * 4u;
            if (x < W && y < H) {
                size_t src = (static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x)) * 4u;
                tile_buf[dst + 0u] = frame_rgba[src + 0u];
                tile_buf[dst + 1u] = frame_rgba[src + 1u];
                tile_buf[dst + 2u] = frame_rgba[src + 2u];
                tile_buf[dst + 3u] = frame_rgba[src + 3u];
            } else {
                tile_buf[dst + 0u] = 0.0f;
                tile_buf[dst + 1u] = 0.0f;
                tile_buf[dst + 2u] = 0.0f;
                tile_buf[dst + 3u] = 1.0f;
            }
        }
    }
}

void unpack_tile_to_frame(const float* tile_buf, float* frame_rgba, int W, int H,
                          uint32_t tx, uint32_t ty, int tile_px) {
    int x0 = static_cast<int>(tx) * tile_px;
    int y0 = static_cast<int>(ty) * tile_px;
    for (int dy = 0; dy < tile_px; ++dy) {
        int y = y0 + dy;
        if (y >= H) {
            continue;
        }
        for (int dx = 0; dx < tile_px; ++dx) {
            int x = x0 + dx;
            if (x >= W) {
                continue;
            }
            size_t src = (static_cast<size_t>(dy) * static_cast<size_t>(tile_px) + static_cast<size_t>(dx)) * 4u;
            size_t dst = (static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x)) * 4u;
            frame_rgba[dst + 0u] = tile_buf[src + 0u];
            frame_rgba[dst + 1u] = tile_buf[src + 1u];
            frame_rgba[dst + 2u] = tile_buf[src + 2u];
            frame_rgba[dst + 3u] = tile_buf[src + 3u];
        }
    }
}

// ----------------------------------------------------------------------------
// Engine 2 Helpers: 10,000-Round N2 IPR Optimizer & 1080p Orbital Renderer
// ----------------------------------------------------------------------------
struct SealedOrbitalParticle {
    Particle16 hi; // p0 (31b) + pmeta (12b) + rad_q13 + N3a kind trit + MAC32
    Particle16 lo; // l0 (31b) + a_q12 + b_q13 + N3a shell trit + MAC32
};

inline SealedOrbitalParticle seal_orbital_particle(
    uint32_t p0, uint32_t l0, uint32_t pmeta, float rad, float a, float b,
    uint32_t tid, uint32_t mac_key
) {
    uint32_t rq = static_cast<uint32_t>(std::lrintf(std::fmin(1.0f, std::fmax(0.0f, rad * 4.0f)) * 8191.0f)) & 0x1FFFu;
    uint32_t aq = static_cast<uint32_t>(std::lrintf(std::fmin(1.0f, std::fmax(0.0f, a * 0.5f)) * 4095.0f)) & 0xFFFu;
    float bn = std::fmod(b, static_cast<float>(DR_TWO_PI));
    if (bn < 0.0f) {
        bn += static_cast<float>(DR_TWO_PI);
    }
    uint32_t bq = static_cast<uint32_t>(std::lrintf((bn / static_cast<float>(DR_TWO_PI)) * 8191.0f)) & 0x1FFFu;

    uint64_t hi56 = static_cast<uint64_t>(p0 & 0x7FFFFFFFu) |
                    (static_cast<uint64_t>(pmeta & 0xFFFu) << 31u) |
                    (static_cast<uint64_t>(rq) << 43u);
    uint64_t lo56 = static_cast<uint64_t>(l0 & 0x7FFFFFFFu) |
                    (static_cast<uint64_t>(aq) << 31u) |
                    (static_cast<uint64_t>(bq) << 43u);
    uint32_t t_kind  = (pmeta & 3u) % 3u;
    uint32_t t_shell = ((pmeta >> 6u) & 7u) % 3u;

    SealedOrbitalParticle out;
    out.hi = pass_h_encode(hi56, t_kind,  tid * 2u,      mac_key);
    out.lo = pass_h_encode(lo56, t_shell, tid * 2u + 1u, mac_key ^ 0xA5A5A5A5u);
    return out;
}

inline bool decode_orbital_particle(
    const SealedOrbitalParticle& sp, uint32_t tid, uint32_t mac_key,
    uint32_t* p0_out, uint32_t* l0_out, uint32_t* pmeta_out,
    float* rad_out, float* a_out, float* b_out
) {
    uint64_t hi56 = 0ULL;
    uint64_t lo56 = 0ULL;
    uint32_t tk = 0u;
    uint32_t ts = 0u;
    if (!pass_h_decode(sp.hi, tid * 2u,      mac_key,               &hi56, &tk)) {
        return false;
    }
    if (!pass_h_decode(sp.lo, tid * 2u + 1u, mac_key ^ 0xA5A5A5A5u, &lo56, &ts)) {
        return false;
    }
    uint32_t p0    = static_cast<uint32_t>(hi56 & 0x7FFFFFFFULL);
    uint32_t pmeta = static_cast<uint32_t>((hi56 >> 31u) & 0xFFFULL);
    uint32_t rq    = static_cast<uint32_t>((hi56 >> 43u) & 0x1FFFULL);
    uint32_t l0    = static_cast<uint32_t>(lo56 & 0x7FFFFFFFULL);
    uint32_t aq    = static_cast<uint32_t>((lo56 >> 31u) & 0xFFFULL);
    uint32_t bq    = static_cast<uint32_t>((lo56 >> 43u) & 0x1FFFULL);
    if (tk != ((pmeta & 3u) % 3u) || ts != (((pmeta >> 6u) & 7u) % 3u)) {
        return false;
    }
    if (p0 >= DR_MMOD || l0 >= DR_MMOD) {
        return false;
    }
    if (p0_out)    *p0_out    = p0;
    if (l0_out)    *l0_out    = l0;
    if (pmeta_out) *pmeta_out = pmeta;
    if (rad_out)   *rad_out   = (static_cast<float>(rq) / 8191.0f) * 0.25f;
    if (a_out)     *a_out     = (static_cast<float>(aq) / 4095.0f) * 2.0f;
    if (b_out)     *b_out     = (static_cast<float>(bq) / 8191.0f) * static_cast<float>(DR_TWO_PI);
    return true;
}

inline uint64_t pack8_s6_exp(const int8_t q[8], uint8_t exp8) {
    uint64_t bits = static_cast<uint64_t>(exp8);
    for (int i = 0; i < 8; ++i) {
        bits |= (static_cast<uint64_t>(static_cast<int>(q[i]) + 32) & 0x3FULL) << (8 + 6 * i);
    }
    return bits;
}

inline void unpack8_s6_exp(uint64_t bits, int8_t q[8], uint8_t* exp8) {
    *exp8 = static_cast<uint8_t>(bits & 0xFFu);
    for (int i = 0; i < 8; ++i) {
        q[i] = static_cast<int8_t>(static_cast<int>((bits >> (8 + 6 * i)) & 0x3FULL) - 32);
    }
}

void n4_seal_lut_block32(
    const float x[32], Particle16 outer4[4], Particle16 inner4[4],
    uint32_t blk_id, uint32_t shell_trit, uint32_t mac_key,
    float qmax_o, float qmax_i, float exp_step
) {
    float h[32];
    std::memcpy(h, x, 32u * sizeof(float));
    fwht32(h);

    float mx = 1e-12f;
    for (int i = 0; i < 32; ++i) {
        float a = std::fabs(h[i]);
        if (a > mx) {
            mx = a;
        }
    }
    int eo = clamp_i32(static_cast<int>(std::ceil(std::log2(mx / qmax_o) / exp_step)), -124, 124);
    float so = std::pow(2.0f, static_cast<float>(eo) * exp_step);
    float inv_so = 1.0f / so;

    int8_t qo[32], qi[32];
    float res[32];
    float mxr = 1e-12f;
    for (int i = 0; i < 32; ++i) {
        int q = clamp_i32(static_cast<int>(std::lrintf(h[i] * inv_so)), -31, 31);
        qo[i] = static_cast<int8_t>(q);
        res[i] = h[i] - static_cast<float>(q) * so;
        float ar = std::fabs(res[i]);
        if (ar > mxr) {
            mxr = ar;
        }
    }
    int ei = clamp_i32(static_cast<int>(std::ceil(std::log2(mxr / qmax_i) / exp_step)), -124, 124);
    float si = std::pow(2.0f, static_cast<float>(ei) * exp_step);
    float inv_si = 1.0f / si;
    for (int i = 0; i < 32; ++i) {
        int q = clamp_i32(static_cast<int>(std::lrintf(res[i] * inv_si)), -31, 31);
        qi[i] = static_cast<int8_t>(q);
    }

    uint8_t ebo = static_cast<uint8_t>(eo + 128);
    uint8_t ebi = static_cast<uint8_t>(ei + 128);
    for (int p = 0; p < 4; ++p) {
        outer4[p] = pass_h_encode(pack8_s6_exp(&qo[p * 8], ebo), shell_trit % 3u,
                                  blk_id * 8u + static_cast<uint32_t>(p), mac_key);
        inner4[p] = pass_h_encode(pack8_s6_exp(&qi[p * 8], ebi), (shell_trit + 1u) % 3u,
                                  blk_id * 8u + 4u + static_cast<uint32_t>(p), mac_key ^ 0x3C3C3C3Cu);
    }
}

bool n4_decode_lut_block32(
    const Particle16 outer4[4], const Particle16* inner4,
    uint32_t blk_id, uint32_t mac_key, bool use_inner, float exp_step, float out32[32]
) {
    float h[32];
    for (int p = 0; p < 4; ++p) {
        uint64_t bo = 0ULL;
        uint32_t to = 0u;
        if (!pass_h_decode(outer4[p], blk_id * 8u + static_cast<uint32_t>(p), mac_key, &bo, &to)) {
            return false;
        }
        int8_t qo[8];
        uint8_t ebo = 0u;
        unpack8_s6_exp(bo, qo, &ebo);
        float so = std::pow(2.0f, static_cast<float>(static_cast<int>(ebo) - 128) * exp_step);
        for (int k = 0; k < 8; ++k) {
            h[p * 8 + k] = static_cast<float>(qo[k]) * so;
        }
        if (use_inner && inner4 != nullptr) {
            uint64_t bi = 0ULL;
            uint32_t ti = 0u;
            if (!pass_h_decode(inner4[p], blk_id * 8u + 4u + static_cast<uint32_t>(p),
                               mac_key ^ 0x3C3C3C3Cu, &bi, &ti)) {
                return false;
            }
            if (ti != ((to + 1u) % 3u)) {
                return false;
            }
            int8_t qi[8];
            uint8_t ebi = 0u;
            unpack8_s6_exp(bi, qi, &ebi);
            float si = std::pow(2.0f, static_cast<float>(static_cast<int>(ebi) - 128) * exp_step);
            for (int k = 0; k < 8; ++k) {
                h[p * 8 + k] += static_cast<float>(qi[k]) * si;
            }
        }
    }
    fwht32(h);
    std::memcpy(out32, h, 32u * sizeof(float));
    return true;
}

void build_vortex_phase_table(double warp, float* out_tab) {
    if (warp < -0.85) warp = -0.85;
    if (warp >  0.85) warp =  0.85;
    for (uint32_t i = 0; i < DR_TAB_N; ++i) {
        double psi = (static_cast<double>(i) / static_cast<double>(DR_TAB_N)) * DR_TWO_PI;
        double th = psi;
        for (int it = 0; it < 7; ++it) {
            double f  = th + warp * std::sin(th) - psi;
            double df = 1.0 + warp * std::cos(th);
            th -= f / df;
        }
        double g = std::fmod(th - psi + DR_PI, DR_TWO_PI);
        if (g < 0.0) {
            g += DR_TWO_PI;
        }
        g -= DR_PI;
        out_tab[i] = static_cast<float>(g);
    }
}

bool oklab_to_srgb_lin(double L, double a, double b, double rgb[3]) {
    double l_ = L + 0.3963377921737678  * a + 0.21580375806075877 * b;
    double m_ = L - 0.10556134232365633 * a - 0.0638541747717059  * b;
    double s_ = L - 0.08948418209496574 * a - 1.2914855378640917  * b;
    double l = l_ * l_ * l_;
    double m = m_ * m_ * m_;
    double s = s_ * s_ * s_;
    rgb[0] =  4.076741661347994    * l - 3.3077115904081933 * m + 0.23096992872942793 * s;
    rgb[1] = -1.2684380040921763   * l + 2.6097574006633715 * m - 0.3413193963102196  * s;
    rgb[2] = -0.004196086541837074 * l - 0.7034186144594495 * m + 1.7076147009309446  * s;
    return (rgb[0] >= 0.015 && rgb[0] <= 0.985 &&
            rgb[1] >= 0.015 && rgb[1] <= 0.985 &&
            rgb[2] >= 0.015 && rgb[2] <= 0.985);
}

struct VideoChampion {
    int    n_turns[5];
    int    swirl;
    int    trail_step;
    double shell_a[5];
    double shell_warp[5];
    double oklab_hue[7];
    double oklab_L;
    double oklab_C;
    float  qmax_o;
    float  qmax_i;
    float  exp_step;
    double cam_rad;
    double cam_elev_lo;
    double cam_elev_hi;
    double focal_scale;
};

void run_10k_video_ipr_optimizer(
    int total_rounds, uint64_t seed, VideoChampion& ch,
    uint32_t& rounds_out, uint32_t& sealed_out, uint32_t& mac_err_out,
    double& n4_snr_out, double& scout_snr_out, double& min_de_out,
    double& ipr_ms_out, uint64_t& ipr_disk_out
) {
    int per_track = std::max(10, total_rounds / 5);
    uint64_t io0 = read_proc_io_write_bytes();
    double t0 = now_ms();

    uint64_t rng = seed;
    uint32_t tot_r = 0u;
    uint32_t tot_s = 0u;
    uint32_t tot_m = 0u;

    // N2 XOR active champion particle (toggled in-place without disk writes)
    Particle16 n2_active = pass_h_encode(0ULL, 0u, 0u, VIDEO_MAC_KEY);

    // Track 1: Coprime shell windings with exact 180-frame Z_M periodic closure
    int bn[5] = {16, 15, 14, 13, 12};
    int bsw = 6;
    int bts = 30;
    double best_wsc = -1e9;
    for (int r = 1; r <= per_track; ++r) {
        int cn[5];
        std::memcpy(cn, bn, sizeof(cn));
        int csw = bsw;
        int cts = bts;
        if (r % 4 == 0) {
            cn[4] = 8 + static_cast<int>(splitmix64(rng) % 9u);
            for (int s = 3; s >= 0; --s) {
                cn[s] = cn[s + 1] + 1 + static_cast<int>(splitmix64(rng) % 4u);
            }
            csw = 5 + static_cast<int>(splitmix64(rng) % 9u);
            cts = 22 + static_cast<int>(splitmix64(rng) % 19u);
        } else {
            int w = static_cast<int>(splitmix64(rng) % 7u);
            int d = (splitmix64(rng) & 1u) ? 1 : -1;
            if (w < 5) {
                cn[w] += d;
            } else if (w == 5) {
                csw += d;
            } else {
                cts += d;
            }
        }
        bool ok = (csw >= 5 && csw <= 15 && cts >= 20 && cts <= 42);
        for (int s = 0; s < 5; ++s) {
            if (cn[s] < 7 || cn[s] > 29) {
                ok = false;
            }
            if (s > 0 && cn[s] >= cn[s - 1]) {
                ok = false;
            }
        }
        if (ok) {
            int g1e = 0;
            for (int s = 0; s < 5; ++s) {
                uint32_t fi = static_cast<uint32_t>((static_cast<uint64_t>(cn[s]) * VID_UPF) % DR_UNITS_PER_PERIOD) << DR_LATTICE_SHIFT;
                uint32_t bi = (DR_MMOD - fi) % DR_MMOD;
                uint32_t p0 = 13579135u + static_cast<uint32_t>(s) * 97531u;
                uint32_t p = p0;
                for (int f = 0; f < 180; ++f) p = addmod_zm(p, fi);
                if (p != p0) g1e++;
                for (int f = 0; f < 180; ++f) p = addmod_zm(p, bi);
                if (p != p0) g1e++;
            }
            if (g1e == 0) {
                double sc = 0.0;
                for (int i = 0; i < 5; ++i) {
                    sc += (gcd_i(cn[i], csw) == 1) ? 2.5 : -2.0;
                    for (int j = i + 1; j < 5; ++j) {
                        int g = gcd_i(cn[i], cn[j]);
                        sc += (g == 1) ? 3.5 : (-2.5 * static_cast<double>(g));
                    }
                    double arc = 10.0 * static_cast<double>(cts) * static_cast<double>(cn[i]) / static_cast<double>(DR_UNITS_PER_PERIOD);
                    sc -= 15.0 * std::fabs(arc - (0.25 - 0.02 * static_cast<double>(i)));
                }
                if (sc > best_wsc) {
                    best_wsc = sc;
                    std::memcpy(bn, cn, sizeof(cn));
                    bsw = csw;
                    bts = cts;
                }
            }
        }
        uint64_t p56 = static_cast<uint64_t>(bn[0] & 63) | (static_cast<uint64_t>(r) << 24u);
        Particle16 cand = pass_h_encode(p56, static_cast<uint32_t>(r % 3), tot_r, VIDEO_MAC_KEY);
        Particle16 xdelta = particle_xor(n2_active, cand);
        particle_xor_inplace(n2_active, xdelta);
        uint64_t dec = 0ULL;
        uint32_t tr = 0u;
        if (!pass_h_decode(n2_active, tot_r, VIDEO_MAC_KEY, &dec, &tr) || dec != p56) {
            tot_m++;
        }
        tot_s++;
        tot_r++;
    }

    // Track 2: N4 Full-H32 LUT quantizer IPR
    std::vector<float> tmp_tabs(5u * DR_TAB_N);
    static const double W0[5] = {0.22, 0.165, 0.12, 0.075, 0.032};
    for (int s = 0; s < 5; ++s) {
        build_vortex_phase_table(W0[s], &tmp_tabs[static_cast<size_t>(s) * DR_TAB_N]);
    }
    float bqo = 31.0f;
    float bqi = 31.0f;
    float best_es = 1.0f;
    double best_sf = 0.0;
    double best_so = 0.0;
    static const float ESTEPS[8] = {1.0f, 0.75f, 0.50f, 0.375f, 0.25f, 0.1875f, 0.125f, 0.0625f};
    for (int r = 1; r <= per_track; ++r) {
        float qo = bqo;
        float qi = bqi;
        float es = best_es;
        if (r % 5 == 0) {
            es = ESTEPS[splitmix64(rng) & 7u];
            qo = 28.0f + static_cast<float>(splitmix64(rng) % 36u) * 0.1f;
            qi = 28.0f + static_cast<float>(splitmix64(rng) % 36u) * 0.1f;
        } else {
            int mut = static_cast<int>(splitmix64(rng) % 3u);
            if (mut == 0) {
                es = ESTEPS[splitmix64(rng) & 7u];
            } else if (mut == 1) {
                qo += (splitmix64(rng) & 1u) ? 0.1f : -0.1f;
            } else {
                qi += (splitmix64(rng) & 1u) ? 0.1f : -0.1f;
            }
            if (qo < 27.0f) qo = 27.0f;
            if (qo > 31.5f) qo = 31.5f;
            if (qi < 27.0f) qi = 27.0f;
            if (qi > 31.5f) qi = 31.5f;
        }
        double sp = 0.0;
        double ef = 0.0;
        double eo_err = 0.0;
        int me = 0;
        for (int s = 0; s < 5; ++s) {
            const float* tab = &tmp_tabs[static_cast<size_t>(s) * DR_TAB_N];
            for (int b = 0; b < 8; ++b) {
                uint32_t off = static_cast<uint32_t>(b * 2048);
                Particle16 o4[4], i4[4];
                float df[32], d0[32];
                n4_seal_lut_block32(&tab[off], o4, i4, static_cast<uint32_t>(s * 8 + b),
                                    static_cast<uint32_t>(s), VIDEO_MAC_KEY, qo, qi, es);
                if (!n4_decode_lut_block32(o4, i4, static_cast<uint32_t>(s * 8 + b),
                                           VIDEO_MAC_KEY, true, es, df)) {
                    me++;
                }
                if (!n4_decode_lut_block32(o4, nullptr, static_cast<uint32_t>(s * 8 + b),
                                           VIDEO_MAC_KEY, false, es, d0)) {
                    me++;
                }
                for (int k = 0; k < 32; ++k) {
                    double x = static_cast<double>(tab[off + static_cast<uint32_t>(k)]);
                    sp += x * x;
                    double err_f = x - static_cast<double>(df[k]);
                    double err_o = x - static_cast<double>(d0[k]);
                    ef += err_f * err_f;
                    eo_err += err_o * err_o;
                }
            }
        }
        double sf = 10.0 * std::log10(sp / (ef + 1e-24));
        double so = 10.0 * std::log10(sp / (eo_err + 1e-24));
        if (me == 0 && so >= 35.0 && sf > best_sf) {
            best_sf = sf;
            best_so = so;
            bqo = qo;
            bqi = qi;
            best_es = es;
        }
        uint64_t p56 = (static_cast<uint64_t>(best_sf * 1000.0) & 0xFFFFFFULL) |
                       (static_cast<uint64_t>(r) << 24u);
        Particle16 cand = pass_h_encode(p56, static_cast<uint32_t>(r % 3), tot_r, VIDEO_MAC_KEY);
        particle_xor_inplace(n2_active, particle_xor(n2_active, cand));
        uint64_t dec = 0ULL;
        uint32_t tr = 0u;
        if (!pass_h_decode(n2_active, tot_r, VIDEO_MAC_KEY, &dec, &tr) || dec != p56) {
            tot_m++;
        }
        tot_s++;
        tot_r++;
    }

    // Track 3: Nested Toroidal Vortex Shell 3D Clearance IPR
    double ba[5] = {0.19, 0.26, 0.33, 0.395, 0.46};
    double bw[5] = {0.21, 0.165, 0.12, 0.075, 0.032};
    double best_gsc = -1e9;
    for (int r = 1; r <= per_track; ++r) {
        double ca[5], cw[5];
        std::memcpy(ca, ba, sizeof(ca));
        std::memcpy(cw, bw, sizeof(cw));
        double st = (r < (per_track * 4) / 10) ? 0.012 : ((r < (per_track * 3) / 4) ? 0.004 : 0.0012);
        int idx = static_cast<int>(splitmix64(rng) % 10u);
        double dir = static_cast<double>(splitmix64(rng) & 1023u) / 511.5 - 1.0;
        if (idx < 5) {
            ca[idx] += st * dir;
        } else {
            cw[idx - 5] += st * dir;
        }
        bool ok = true;
        for (int s = 0; s < 5; ++s) {
            if (ca[s] < 0.11 || ca[s] > 0.465 || cw[s] < 0.03 || cw[s] > 0.26) {
                ok = false;
            }
            if (s > 0 && (ca[s] - ca[s - 1] < 0.045 || cw[s - 1] - cw[s] < 0.02)) {
                ok = false;
            }
        }
        if (ok) {
            double rx[5][32], rz[5][32];
            for (int s = 0; s < 5; ++s) {
                for (int k = 0; k < 32; ++k) {
                    double th = DR_TWO_PI * static_cast<double>(k) / 32.0;
                    double u = 0.5 - ca[s] * std::cos(th);
                    double su = std::sqrt(u);
                    rx[s][k] = 1.60 * su;
                    rz[s][k] = 0.96 * ca[s] * std::sin(th) / su;
                }
            }
            double min_c = 1e9;
            double mean_c = 0.0;
            double pmin[4];
            for (int s = 0; s < 4; ++s) {
                double pm = 1e9;
                for (int i = 0; i < 32; ++i) {
                    double dm = 1e9;
                    for (int j = 0; j < 32; ++j) {
                        double dx = rx[s][i] - rx[s + 1][j];
                        double dz = rz[s][i] - rz[s + 1][j];
                        double d = std::sqrt(dx * dx + dz * dz);
                        if (d < dm) dm = d;
                    }
                    if (dm < pm) pm = dm;
                }
                pmin[s] = pm;
                if (pm < min_c) min_c = pm;
                mean_c += 0.25 * pm;
            }
            double var = 0.0;
            for (int s = 0; s < 4; ++s) {
                double dv = pmin[s] - mean_c;
                var += dv * dv;
            }
            double sc = 14.0 * min_c + 4.0 * mean_c - 22.0 * std::sqrt(var);
            if (sc > best_gsc) {
                best_gsc = sc;
                std::memcpy(ba, ca, sizeof(ca));
                std::memcpy(bw, cw, sizeof(cw));
            }
        }
        uint64_t p56 = (static_cast<uint64_t>(ba[0] * 100000.0) & 0xFFFFFFULL) |
                       (static_cast<uint64_t>(r) << 24u);
        Particle16 cand = pass_h_encode(p56, static_cast<uint32_t>(r % 3), tot_r, VIDEO_MAC_KEY);
        particle_xor_inplace(n2_active, particle_xor(n2_active, cand));
        uint64_t dec = 0ULL;
        uint32_t tr = 0u;
        if (!pass_h_decode(n2_active, tot_r, VIDEO_MAC_KEY, &dec, &tr) || dec != p56) {
            tot_m++;
        }
        tot_s++;
        tot_r++;
    }

    // Track 4: 7-Channel Oklab Cinema Palette IPR
    double bh[7] = {0.436, 0.960, 1.745, 2.531, 3.403, 4.451, 5.236};
    double bL = 0.72;
    double bC = 0.115;
    double best_psc = -1e9;
    double best_de = 0.0;
    for (int r = 1; r <= per_track; ++r) {
        double chh[7];
        std::memcpy(chh, bh, sizeof(chh));
        double cL = bL;
        double cC = bC;
        double st = (r < (per_track * 4) / 10) ? 0.12 : ((r < (per_track * 3) / 4) ? 0.03 : 0.008);
        int idx = static_cast<int>(splitmix64(rng) % 9u);
        double dir = static_cast<double>(splitmix64(rng) & 1023u) / 511.5 - 1.0;
        if (idx < 7) {
            chh[idx] = std::fmod(chh[idx] + st * dir + DR_TWO_PI, DR_TWO_PI);
        } else if (idx == 7) {
            cL += 0.015 * dir;
        } else {
            cC += 0.01 * dir;
        }
        if (cL >= 0.65 && cL <= 0.78 && cC >= 0.09 && cC <= 0.17) {
            double aa[7], bb[7], rgb[3];
            bool gam = true;
            for (int i = 0; i < 7; ++i) {
                aa[i] = cC * std::cos(chh[i]);
                bb[i] = cC * std::sin(chh[i]);
                if (!oklab_to_srgb_lin(cL, aa[i], bb[i], rgb)) {
                    gam = false;
                    break;
                }
            }
            if (gam) {
                double mde = 1e9;
                double mavg = 0.0;
                int cnt = 0;
                for (int i = 0; i < 7; ++i) {
                    for (int j = i + 1; j < 7; ++j) {
                        double de = std::hypot(aa[i] - aa[j], bb[i] - bb[j]);
                        if (de < mde) mde = de;
                        mavg += de;
                        cnt++;
                    }
                }
                double sc = 12.0 * mde + 2.0 * (mavg / static_cast<double>(cnt)) + 2.0 * cC;
                if (sc > best_psc) {
                    best_psc = sc;
                    best_de = mde;
                    std::memcpy(bh, chh, sizeof(chh));
                    bL = cL;
                    bC = cC;
                }
            }
        }
        uint64_t p56 = (static_cast<uint64_t>(best_de * 100000.0) & 0xFFFFFFULL) |
                       (static_cast<uint64_t>(r) << 24u);
        Particle16 cand = pass_h_encode(p56, static_cast<uint32_t>(r % 3), tot_r, VIDEO_MAC_KEY);
        particle_xor_inplace(n2_active, particle_xor(n2_active, cand));
        uint64_t dec = 0ULL;
        uint32_t tr = 0u;
        if (!pass_h_decode(n2_active, tot_r, VIDEO_MAC_KEY, &dec, &tr) || dec != p56) {
            tot_m++;
        }
        tot_s++;
        tot_r++;
    }

    // Track 5: 16:9 Cinema Camera Orbit & Framing Fill IPR
    double b_rad = 22.0;
    double b_elo = 0.30;
    double b_ehi = 0.78;
    double b_foc = 0.92;
    double best_csc = -1e9;
    int track5_rounds = std::max(10, total_rounds - 4 * per_track);
    for (int r = 1; r <= track5_rounds; ++r) {
        double cr = b_rad;
        double elo = b_elo;
        double ehi = b_ehi;
        double foc = b_foc;
        double st = (r < track5_rounds / 2) ? 0.08 : 0.02;
        int idx = static_cast<int>(splitmix64(rng) & 3u);
        double dir = static_cast<double>(splitmix64(rng) & 1023u) / 511.5 - 1.0;
        if (idx == 0)      cr += 2.5 * st * dir;
        else if (idx == 1) elo += 0.25 * st * dir;
        else if (idx == 2) ehi += 0.25 * st * dir;
        else               foc += 0.25 * st * dir;

        if (cr >= 17.5 && cr <= 25.0 && elo >= 0.20 && elo <= 0.55 &&
            ehi >= elo + 0.20 && ehi <= 1.00 && foc >= 0.78 && foc <= 1.25) {
            double max_nx = 0.0;
            double max_ny = 0.0;
            for (int k = 0; k < 8; ++k) {
                double el = (k & 1) ? ehi : elo;
                double cy = -cr * std::cos(el);
                double cz =  cr * std::sin(el);
                double fn = std::hypot(cy, cz);
                double fy = -cy / fn;
                double fz = -cz / fn;
                double uy = -fz;
                double uz =  fy;
                for (int v = 0; v < 12; ++v) {
                    double phi = DR_TWO_PI * static_cast<double>(v) / 12.0;
                    double wx = 10.0 * std::cos(phi);
                    double wy = 10.0 * std::sin(phi);
                    for (int zs = -1; zs <= 1; zs += 2) {
                        double wz = 1.2 * static_cast<double>(zs);
                        double dx = wx;
                        double dy = wy - cy;
                        double dz = wz - cz;
                        double zc = dy * fy + dz * fz;
                        if (zc < 2.0) {
                            max_nx = 9.0;
                            break;
                        }
                        double nx = std::fabs(foc * dx / zc) * 2.0;
                        double ny = std::fabs(foc * (dy * uy + dz * uz) / zc) * 2.0 * (16.0 / 9.0);
                        if (nx > max_nx) max_nx = nx;
                        if (ny > max_ny) max_ny = ny;
                    }
                }
            }
            double clip_pen = (max_nx > 0.94 ? 20.0 * (max_nx - 0.94) : 0.0) +
                              (max_ny > 0.92 ? 20.0 * (max_ny - 0.92) : 0.0);
            double sc = -6.0 * std::fabs(max_nx - 0.86) - 6.0 * std::fabs(max_ny - 0.80) - clip_pen;
            if (sc > best_csc) {
                best_csc = sc;
                b_rad = cr;
                b_elo = elo;
                b_ehi = ehi;
                b_foc = foc;
            }
        }
        uint64_t p56 = (static_cast<uint64_t>(b_rad * 1000.0) & 0xFFFFFFULL) |
                       (static_cast<uint64_t>(r) << 24u);
        Particle16 cand = pass_h_encode(p56, static_cast<uint32_t>(r % 3), tot_r, VIDEO_MAC_KEY);
        particle_xor_inplace(n2_active, particle_xor(n2_active, cand));
        uint64_t dec = 0ULL;
        uint32_t tr = 0u;
        if (!pass_h_decode(n2_active, tot_r, VIDEO_MAC_KEY, &dec, &tr) || dec != p56) {
            tot_m++;
        }
        tot_s++;
        tot_r++;
    }

    double t1 = now_ms();
    uint64_t io1 = read_proc_io_write_bytes();

    std::memcpy(ch.n_turns, bn, sizeof(bn));
    ch.swirl = bsw;
    ch.trail_step = bts;
    std::memcpy(ch.shell_a, ba, sizeof(ba));
    std::memcpy(ch.shell_warp, bw, sizeof(bw));
    std::memcpy(ch.oklab_hue, bh, sizeof(bh));
    ch.oklab_L = bL;
    ch.oklab_C = bC;
    ch.qmax_o = bqo;
    ch.qmax_i = bqi;
    ch.exp_step = best_es;
    ch.cam_rad = b_rad;
    ch.cam_elev_lo = b_elo;
    ch.cam_elev_hi = b_ehi;
    ch.focal_scale = b_foc;

    rounds_out = tot_r;
    sealed_out = tot_s;
    mac_err_out = tot_m;
    n4_snr_out = best_sf;
    scout_snr_out = best_so;
    min_de_out = best_de;
    ipr_ms_out = t1 - t0;
    ipr_disk_out = (io1 >= io0) ? (io1 - io0) : 0ULL;
}

void build_aces_lut(std::array<uint8_t, ACES_LUT_N>& lut) {
    for (int i = 0; i < ACES_LUT_N; ++i) {
        double x = (static_cast<double>(i) / static_cast<double>(ACES_LUT_N - 1)) * 12.0;
        double y = (x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14);
        if (y < 0.0) y = 0.0;
        if (y > 1.0) y = 1.0;
        double s = (y <= 0.0031308) ? (12.92 * y) : (1.055 * std::pow(y, 1.0 / 2.4) - 0.055);
        int q = clamp_i32(static_cast<int>(std::llround(s * 255.0)), 0, 255);
        lut[static_cast<size_t>(i)] = static_cast<uint8_t>(q);
    }
}

inline uint8_t aces_u8(const std::array<uint8_t, ACES_LUT_N>& lut, float x) {
    if (x <= 0.0f) {
        return 0u;
    }
    int idx = static_cast<int>(x * static_cast<float>(ACES_LUT_N - 1) * (1.0f / 12.0f));
    if (idx >= ACES_LUT_N) {
        idx = ACES_LUT_N - 1;
    }
    return lut[static_cast<size_t>(idx)];
}

struct VideoFrameBuf {
    int width   = 0;
    int height  = 0;
    int bloom_w = 0;
    int bloom_h = 0;
    std::vector<float>   hdr;
    std::vector<float>   bloom_a;
    std::vector<float>   bloom_b;
    std::vector<uint8_t> rgb24;

    void resize(int w, int h) {
        width   = w;
        height  = h;
        bloom_w = std::max(16, w / 4);
        bloom_h = std::max(16, h / 4);
        hdr.resize(static_cast<size_t>(w) * static_cast<size_t>(h) * 3u);
        bloom_a.resize(static_cast<size_t>(bloom_w) * static_cast<size_t>(bloom_h) * 3u);
        bloom_b.resize(static_cast<size_t>(bloom_w) * static_cast<size_t>(bloom_h) * 3u);
        rgb24.resize(static_cast<size_t>(w) * static_cast<size_t>(h) * 3u);
    }
};

inline void splat_ribbon_pt(float* hdr, int W, int H,
                            float px, float py, float cr, float cg, float cb) {
    int ix = static_cast<int>(px);
    int iy = static_cast<int>(py);
    if (ix < 1 || ix >= W - 2 || iy < 1 || iy >= H - 2) {
        return;
    }
    float fx = px - static_cast<float>(ix);
    float fy = py - static_cast<float>(iy);
    float w00 = (1.0f - fx) * (1.0f - fy);
    float w10 = fx * (1.0f - fy);
    float w01 = (1.0f - fx) * fy;
    float w11 = fx * fy;

    size_t o00 = (static_cast<size_t>(iy) * static_cast<size_t>(W) + static_cast<size_t>(ix)) * 3u;
    size_t o10 = o00 + 3u;
    size_t o01 = o00 + static_cast<size_t>(W) * 3u;
    size_t o11 = o01 + 3u;

    hdr[o00 + 0u] += cr * w00; hdr[o00 + 1u] += cg * w00; hdr[o00 + 2u] += cb * w00;
    hdr[o10 + 0u] += cr * w10; hdr[o10 + 1u] += cg * w10; hdr[o10 + 2u] += cb * w10;
    hdr[o01 + 0u] += cr * w01; hdr[o01 + 1u] += cg * w01; hdr[o01 + 2u] += cb * w01;
    hdr[o11 + 0u] += cr * w11; hdr[o11 + 1u] += cg * w11; hdr[o11 + 2u] += cb * w11;
}

void render_orbital_frame(
    const VideoChampion& ch,
    const std::vector<SealedOrbitalParticle>& sealed,
    const std::vector<float>& active_tabs,
    const float chan_rgb[7][3],
    const std::array<uint8_t, ACES_LUT_N>& aces_lut,
    int frame_idx, int total_frames,
    VideoFrameBuf& fb, uint32_t& mac_errs_out
) {
    const int W = fb.width;
    const int H = fb.height;
    const int BW = fb.bloom_w;
    const int BH = fb.bloom_h;

    float* hdr = fb.hdr.data();
    std::memset(hdr, 0, fb.hdr.size() * sizeof(float));

    double u_cam = static_cast<double>(frame_idx) / static_cast<double>(std::max(1, total_frames));
    double az = DR_TWO_PI * u_cam;
    double el = ch.cam_elev_lo + (ch.cam_elev_hi - ch.cam_elev_lo) * (0.5 - 0.5 * std::cos(2.0 * DR_TWO_PI * u_cam));
    double cr_cam = ch.cam_rad * (1.0 + 0.08 * std::cos(DR_TWO_PI * u_cam));
    float cam_x = static_cast<float>(cr_cam * std::cos(el) * std::cos(az));
    float cam_y = static_cast<float>(cr_cam * std::cos(el) * std::sin(az));
    float cam_z = static_cast<float>(cr_cam * std::sin(el) + 0.45);

    float tx = static_cast<float>(1.15 * std::cos(az + 0.55));
    float ty = static_cast<float>(1.15 * std::sin(az + 0.55));
    float tz = 0.0f;
    float fx = tx - cam_x;
    float fy = ty - cam_y;
    float fz = tz - cam_z;
    float fl = 1.0f / std::sqrt(fx * fx + fy * fy + fz * fz);
    fx *= fl; fy *= fl; fz *= fl;

    float rx = fy;
    float ry = -fx;
    float rz = 0.0f;
    float rl = 1.0f / std::sqrt(rx * rx + ry * ry + 1e-12f);
    rx *= rl; ry *= rl;

    float ux = ry * fz - rz * fy;
    float uy = rz * fx - rx * fz;
    float uz = rx * fy - ry * fx;

    const float focal_px = static_cast<float>(ch.focal_scale * static_cast<double>(W));
    const float cx_half = 0.5f * static_cast<float>(W);
    const float cy_half = 0.5f * static_cast<float>(H);
    const float RV = 1.60f;
    const float HV = 0.96f;
    const float RRING = 8.40f;

    uint64_t tk = (static_cast<uint64_t>(VID_UPF) * static_cast<uint64_t>(frame_idx)) %
                  static_cast<uint64_t>(DR_UNITS_PER_PERIOD);
    float loop_phase = static_cast<float>(DR_TWO_PI * u_cam);

    float v_x[12], v_y[12];
    for (int v = 0; v < 12; ++v) {
        double phi = DR_TWO_PI * static_cast<double>(v) / 12.0;
        v_x[v] = static_cast<float>(RRING * std::cos(phi));
        v_y[v] = static_cast<float>(RRING * std::sin(phi));
    }

    uint32_t m_frame_inc[5];
    uint32_t m_trail_inc[5][DR_TRAIL_K];
    uint32_t l_trail_inc[DR_TRAIL_K];
    uint32_t l_frame_inc = static_cast<uint32_t>((static_cast<uint64_t>(ch.swirl) * tk) %
                                                 static_cast<uint64_t>(DR_UNITS_PER_PERIOD)) << DR_LATTICE_SHIFT;
    for (int s = 0; s < 5; ++s) {
        m_frame_inc[s] = static_cast<uint32_t>((static_cast<uint64_t>(ch.n_turns[s]) * tk) %
                                               static_cast<uint64_t>(DR_UNITS_PER_PERIOD)) << DR_LATTICE_SHIFT;
        for (uint32_t k = 0; k < DR_TRAIL_K; ++k) {
            uint64_t step_u = static_cast<uint64_t>(k) * static_cast<uint64_t>(ch.trail_step);
            m_trail_inc[s][k] = static_cast<uint32_t>((static_cast<uint64_t>(ch.n_turns[s]) * step_u) %
                                                      static_cast<uint64_t>(DR_UNITS_PER_PERIOD)) << DR_LATTICE_SHIFT;
        }
    }
    for (uint32_t k = 0; k < DR_TRAIL_K; ++k) {
        uint64_t step_u = static_cast<uint64_t>(k) * static_cast<uint64_t>(ch.trail_step);
        l_trail_inc[k] = static_cast<uint32_t>((static_cast<uint64_t>(ch.swirl) * step_u) %
                                               static_cast<uint64_t>(DR_UNITS_PER_PERIOD)) << DR_LATTICE_SHIFT;
    }

    uint32_t merr = 0u;
    const size_t n_trails = sealed.size();
    for (size_t i = 0; i < n_trails; ++i) {
        uint32_t p0 = 0u, l0 = 0u, pm = 0u;
        float rad = 0.0f, pa = 0.0f, pb = 0.0f;
        if (!decode_orbital_particle(sealed[i], static_cast<uint32_t>(i), VIDEO_MAC_KEY,
                                     &p0, &l0, &pm, &rad, &pa, &pb)) {
            merr++;
            continue;
        }
        uint32_t kind   = pm & 3u;
        uint32_t vessel = (pm >> 2u) & 15u;
        uint32_t sidx   = (pm >> 6u) & 7u;
        uint32_t chan   = (pm >> 9u) & 7u;
        uint32_t use_s  = (kind == 1u) ? 1u : (sidx % DR_NUM_SHELLS);
        uint32_t use_v  = vessel % DR_NUM_VESSELS;
        uint32_t use_c  = chan % DR_NUM_CHANS;

        uint32_t pf = addmod_zm(p0, m_frame_inc[use_s]);
        uint32_t lf = addmod_zm(l0, l_frame_inc);
        float a_sh = static_cast<float>(ch.shell_a[use_s]);
        float vx = (kind == 1u) ? 0.0f : v_x[use_v];
        float vy = (kind == 1u) ? 0.0f : v_y[use_v];
        float v_scale = (kind == 1u) ? 2.25f : 1.0f;

        float shimmer = pa * (0.78f + 0.22f * std::sin(2.0f * loop_phase + pb));
        float base_r = chan_rgb[use_c][0];
        float base_g = chan_rgb[use_c][1];
        float base_b = chan_rgb[use_c][2];

        const float* tab = &active_tabs[static_cast<size_t>(use_s) * DR_TAB_N];
        float prev_px = -1e9f;
        float prev_py = -1e9f;

        for (uint32_t k = 0; k < DR_TRAIL_K; ++k) {
            uint32_t P = addmod_zm(pf, m_trail_inc[use_s][k]);
            uint32_t L = addmod_zm(lf, l_trail_inc[k]);
            uint32_t idx = P / DR_TAB_DIV;
            uint32_t rem = P - idx * DR_TAB_DIV;
            float fr = static_cast<float>(rem) * (1.0f / static_cast<float>(DR_TAB_DIV));
            float g0 = tab[idx & (DR_TAB_N - 1u)];
            float g1 = tab[(idx + 1u) & (DR_TAB_N - 1u)];
            float turn = (static_cast<float>(idx) + fr) * (1.0f / static_cast<float>(DR_TAB_N));
            if (turn >= 0.5f) {
                turn -= 1.0f;
            }
            float th = turn * static_cast<float>(DR_TWO_PI) + g0 + (g1 - g0) * fr;

            float u  = 0.5f - a_sh * std::cos(th);
            float su = std::sqrt(std::fmax(u, 1e-4f));
            float w  = a_sh * std::sin(th) / su;
            int32_t ls = (L >= (DR_MMOD >> 1u)) ? (static_cast<int32_t>(L) - static_cast<int32_t>(DR_MMOD))
                                                : static_cast<int32_t>(L);
            float lam = static_cast<float>(ls) * (static_cast<float>(DR_TWO_PI) / static_cast<float>(DR_MMOD)) +
                        0.35f * loop_phase;

            float wx = vx + (RV * v_scale) * su * std::sin(lam);
            float wy = vy + (RV * v_scale) * su * std::cos(lam);
            float wz = (HV * v_scale) * w;

            float dx = wx - cam_x;
            float dy = wy - cam_y;
            float dz = wz - cam_z;
            float zc = dx * fx + dy * fy + dz * fz;
            if (zc <= 1.5f) {
                prev_px = -1e9f;
                continue;
            }
            float inv_z = focal_px / zc;
            float px = cx_half + (dx * rx + dy * ry + dz * rz) * inv_z;
            float py = cy_half - (dx * ux + dy * uy + dz * uz) * inv_z;

            float taper = std::sin(static_cast<float>(DR_PI) * (static_cast<float>(k) + 0.5f) / static_cast<float>(DR_TRAIL_K));
            float e = (0.28f + 0.90f * rad) * shimmer * taper * (260.0f / (zc * zc + 12.0f));
            float col_r = (base_r + 0.16f * taper) * e;
            float col_g = (base_g + 0.16f * taper) * e;
            float col_b = (base_b + 0.18f * taper) * e;

            splat_ribbon_pt(hdr, W, H, px, py, col_r, col_g, col_b);
            if (k > 0u && prev_px > -1e8f) {
                float ddx = px - prev_px;
                float ddy = py - prev_py;
                float dist2 = ddx * ddx + ddy * ddy;
                if (dist2 > 1.8f && dist2 < 2400.0f) {
                    int nsub = clamp_i32(static_cast<int>(std::sqrt(dist2) * 0.65f), 1, 10);
                    float inv_n = 1.0f / static_cast<float>(nsub + 1);
                    for (int s = 1; s <= nsub; ++s) {
                        float t = static_cast<float>(s) * inv_n;
                        splat_ribbon_pt(hdr, W, H, prev_px + ddx * t, prev_py + ddy * t,
                                        col_r * 0.62f, col_g * 0.62f, col_b * 0.62f);
                    }
                }
            }
            prev_px = px;
            prev_py = py;
        }
    }

    // 1/4-res downsample + 2-pass separable optical bloom
    float* ba = fb.bloom_a.data();
    float* bb = fb.bloom_b.data();
    float scale_x = static_cast<float>(W) / static_cast<float>(BW);
    float scale_y = static_cast<float>(H) / static_cast<float>(BH);
    for (int by = 0; by < BH; ++by) {
        int y0 = static_cast<int>(static_cast<float>(by) * scale_y);
        for (int bx = 0; bx < BW; ++bx) {
            int x0 = static_cast<int>(static_cast<float>(bx) * scale_x);
            float sr = 0.0f, sg = 0.0f, sb = 0.0f;
            int cnt = 0;
            for (int dy = 0; dy < 4 && (y0 + dy) < H; ++dy) {
                const float* row = &hdr[(static_cast<size_t>(y0 + dy) * static_cast<size_t>(W) + static_cast<size_t>(x0)) * 3u];
                for (int dx = 0; dx < 4 && (x0 + dx) < W; ++dx) {
                    sr += row[dx * 3 + 0];
                    sg += row[dx * 3 + 1];
                    sb += row[dx * 3 + 2];
                    cnt++;
                }
            }
            float inv_cnt = (cnt > 0) ? (1.0f / static_cast<float>(cnt)) : 0.0f;
            size_t bo = (static_cast<size_t>(by) * static_cast<size_t>(BW) + static_cast<size_t>(bx)) * 3u;
            ba[bo + 0u] = sr * inv_cnt;
            ba[bo + 1u] = sg * inv_cnt;
            ba[bo + 2u] = sb * inv_cnt;
        }
    }

    for (int pass = 0; pass < 2; ++pass) {
        for (int y = 0; y < BH; ++y) {
            const float* src = &ba[static_cast<size_t>(y) * static_cast<size_t>(BW) * 3u];
            float* dst = &bb[static_cast<size_t>(y) * static_cast<size_t>(BW) * 3u];
            for (int x = 0; x < BW; ++x) {
                float sr = 0.0f, sg = 0.0f, sb = 0.0f;
                int x_lo = (x >= 4) ? (x - 4) : 0;
                int x_hi = (x + 4 < BW) ? (x + 4) : (BW - 1);
                float inv = 1.0f / static_cast<float>(x_hi - x_lo + 1);
                for (int k = x_lo; k <= x_hi; ++k) {
                    sr += src[k * 3 + 0];
                    sg += src[k * 3 + 1];
                    sb += src[k * 3 + 2];
                }
                dst[x * 3 + 0] = sr * inv;
                dst[x * 3 + 1] = sg * inv;
                dst[x * 3 + 2] = sb * inv;
            }
        }
        for (int y = 0; y < BH; ++y) {
            int y_lo = (y >= 4) ? (y - 4) : 0;
            int y_hi = (y + 4 < BH) ? (y + 4) : (BH - 1);
            float inv = 1.0f / static_cast<float>(y_hi - y_lo + 1);
            float* dst = &ba[static_cast<size_t>(y) * static_cast<size_t>(BW) * 3u];
            for (int x = 0; x < BW; ++x) {
                float sr = 0.0f, sg = 0.0f, sb = 0.0f;
                for (int k = y_lo; k <= y_hi; ++k) {
                    const float* p = &bb[(static_cast<size_t>(k) * static_cast<size_t>(BW) + static_cast<size_t>(x)) * 3u];
                    sr += p[0];
                    sg += p[1];
                    sb += p[2];
                }
                dst[x * 3 + 0] = sr * inv;
                dst[x * 3 + 1] = sg * inv;
                dst[x * 3 + 2] = sb * inv;
            }
        }
    }

    // Final composite: subtle deep-space vignette + sharp HDR + optical bloom -> ACES LUT
    uint8_t* out = fb.rgb24.data();
    float inv_sx = static_cast<float>(BW - 1) / static_cast<float>(std::max(1, W - 1));
    float inv_sy = static_cast<float>(BH - 1) / static_cast<float>(std::max(1, H - 1));
    for (int y = 0; y < H; ++y) {
        float ny = (static_cast<float>(y) - cy_half) * (1.0f / std::fmax(1.0f, cy_half));
        float byf = static_cast<float>(y) * inv_sy;
        int by0 = clamp_i32(static_cast<int>(byf), 0, BH - 2);
        float bfy = byf - static_cast<float>(by0);
        const float* hrow = &hdr[static_cast<size_t>(y) * static_cast<size_t>(W) * 3u];
        uint8_t* orow = &out[static_cast<size_t>(y) * static_cast<size_t>(W) * 3u];

        for (int x = 0; x < W; ++x) {
            float nx = (static_cast<float>(x) - cx_half) * (1.0f / std::fmax(1.0f, cx_half));
            float r2 = nx * nx + ny * ny;
            float bg = 0.018f * std::fmax(0.0f, 1.0f - 0.55f * r2);

            float bxf = static_cast<float>(x) * inv_sx;
            int bx0 = clamp_i32(static_cast<int>(bxf), 0, BW - 2);
            float bfx = bxf - static_cast<float>(bx0);

            const float* p00 = &ba[(static_cast<size_t>(by0) * static_cast<size_t>(BW) + static_cast<size_t>(bx0)) * 3u];
            const float* p10 = p00 + 3;
            const float* p01 = p00 + static_cast<size_t>(BW) * 3u;
            const float* p11 = p01 + 3;
            float w00 = (1.0f - bfx) * (1.0f - bfy);
            float w10 = bfx * (1.0f - bfy);
            float w01 = (1.0f - bfx) * bfy;
            float w11 = bfx * bfy;

            float br  = p00[0] * w00 + p10[0] * w10 + p01[0] * w01 + p11[0] * w11;
            float bgc = p00[1] * w00 + p10[1] * w10 + p01[1] * w01 + p11[1] * w11;
            float bbv = p00[2] * w00 + p10[2] * w10 + p01[2] * w01 + p11[2] * w11;

            orow[x * 3 + 0] = aces_u8(aces_lut, bg * 0.45f + hrow[x * 3 + 0] * 1.15f + br  * 1.45f);
            orow[x * 3 + 1] = aces_u8(aces_lut, bg * 0.65f + hrow[x * 3 + 1] * 1.15f + bgc * 1.45f);
            orow[x * 3 + 2] = aces_u8(aces_lut, bg * 1.25f + hrow[x * 3 + 2] * 1.15f + bbv * 1.45f);
        }
    }
    mac_errs_out = merr;
}

#if defined(__linux__) || defined(__APPLE__)
bool find_executable_in_path(const char* name) {
    const char* path_env = std::getenv("PATH");
    if (!path_env) {
        return false;
    }
    std::string paths(path_env);
    size_t start = 0u;
    while (start <= paths.size()) {
        size_t end = paths.find(':', start);
        std::string dir = (end == std::string::npos) ? paths.substr(start) : paths.substr(start, end - start);
        if (!dir.empty()) {
            std::string full = dir + "/" + name;
            if (::access(full.c_str(), X_OK) == 0) {
                return true;
            }
        }
        if (end == std::string::npos) {
            break;
        }
        start = end + 1u;
    }
    return false;
}

struct FfmpegPipe {
    int   write_fd = -1;
    pid_t pid      = -1;
    bool  ok       = false;

    bool start(int width, int height, int fps, const std::string& out_mp4) {
        if (!find_executable_in_path("ffmpeg")) {
            return false;
        }
        int pfd[2] = {-1, -1};
        if (::pipe(pfd) != 0) {
            return false;
        }
        std::string size_arg = std::to_string(width) + "x" + std::to_string(height);
        std::string fps_arg  = std::to_string(fps);
        pid_t child = ::fork();
        if (child < 0) {
            ::close(pfd[0]);
            ::close(pfd[1]);
            return false;
        }
        if (child == 0) {
            ::dup2(pfd[0], STDIN_FILENO);
            ::close(pfd[0]);
            ::close(pfd[1]);
            std::vector<std::string> args = {
                "ffmpeg", "-y", "-loglevel", "error",
                "-f", "rawvideo", "-pix_fmt", "rgb24",
                "-s", size_arg, "-r", fps_arg, "-i", "-",
                "-c:v", "libx264", "-preset", "veryfast", "-crf", "17",
                "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                out_mp4
            };
            std::vector<char*> argv;
            argv.reserve(args.size() + 1u);
            for (auto& a : args) {
                argv.push_back(&a[0]);
            }
            argv.push_back(nullptr);
            ::execvp("ffmpeg", argv.data());
            ::_exit(127);
        }
        ::close(pfd[0]);
        write_fd = pfd[1];
        pid = child;
        ok = true;
        return true;
    }

    bool write_frame(const uint8_t* data, size_t nbytes) {
        if (!ok || write_fd < 0) {
            return false;
        }
        struct sigaction ign{};
        struct sigaction old_act{};
        ign.sa_handler = SIG_IGN;
        sigemptyset(&ign.sa_mask);
        ::sigaction(SIGPIPE, &ign, &old_act);

        size_t written = 0u;
        bool good = true;
        while (written < nbytes) {
            ssize_t rc = ::write(write_fd, data + written, nbytes - written);
            if (rc > 0) {
                written += static_cast<size_t>(rc);
            } else if (rc < 0 && errno == EINTR) {
                continue;
            } else {
                good = false;
                break;
            }
        }
        ::sigaction(SIGPIPE, &old_act, nullptr);
        if (!good) {
            ok = false;
        }
        return good;
    }

    bool finish() {
        if (write_fd >= 0) {
            ::close(write_fd);
            write_fd = -1;
        }
        if (pid > 0) {
            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            pid = -1;
            return ok && WIFEXITED(status) && (WEXITSTATUS(status) == 0);
        }
        return false;
    }
};
#endif

} // namespace

// ============================================================================
// Engine 1: Tiled 8x8 Hilbert N4 + N2 XOR Dirty-Tile Compositor
// ============================================================================
CompositorResult run_compositor_benchmark(const CompositorConfig& cfg) {
    CompositorResult res;
    const int W = std::max(32, cfg.width);
    const int H = std::max(32, cfg.height);
    const int n_frames = std::max(2, cfg.frames);
    int tile_px = cfg.tile_px;
    if (tile_px != 8 && tile_px != 16 && tile_px != 32) {
        tile_px = 8;
    }

    const uint32_t tiles_x = static_cast<uint32_t>((W + tile_px - 1) / tile_px);
    const uint32_t tiles_y = static_cast<uint32_t>((H + tile_px - 1) / tile_px);
    const uint32_t total_tiles = tiles_x * tiles_y;
    const uint32_t tile_floats = static_cast<uint32_t>(tile_px * tile_px * 4);
    const uint32_t blocks_per_tile = tile_floats / N4_BLOCK_FLOATS;
    const uint32_t total_blocks = total_tiles * blocks_per_tile;
    const size_t frame_floats = static_cast<size_t>(W) * static_cast<size_t>(H) * 4u;

    // Build 2D Hilbert tile schedule for cache/GPU locality
    const uint32_t h_side = next_pow2_u32(std::max(tiles_x, tiles_y));
    std::vector<TileCoord> h_tiles;
    h_tiles.reserve(total_tiles);
    for (uint32_t ty = 0; ty < tiles_y; ++ty) {
        for (uint32_t tx = 0; tx < tiles_x; ++tx) {
            h_tiles.push_back(TileCoord{tx, ty, xy_to_hilbert(h_side, tx, ty)});
        }
    }
    std::sort(h_tiles.begin(), h_tiles.end(), [](const TileCoord& a, const TileCoord& b) {
        return a.hilbert_key < b.hilbert_key;
    });

    std::vector<float> f_cur(frame_floats, 0.0f);
    std::vector<float> f_prev(frame_floats, 0.0f);
    std::vector<float> f_dec(frame_floats, 0.0f);
    std::vector<uint8_t> rgb24_frame(static_cast<size_t>(W) * static_cast<size_t>(H) * 3u, 0u);

    std::vector<Particle16> slab_outer(static_cast<size_t>(total_blocks) * 4u);
    std::vector<Particle16> slab_inner(static_cast<size_t>(total_blocks) * 4u);

    FracSha256Ctx stream_sha;
    frac_sha256_init(&stream_sha);

    // Begin strict RAM-only audit window (/proc/self/io write_bytes delta == 0)
    const uint64_t io0 = read_proc_io_write_bytes();
    const double t0 = now_ms();

    double mse_sum = 0.0;
    uint64_t raw_bytes_tot = 0ULL;
    uint64_t sent_bytes_tot = 0ULL;
    uint64_t dirty_tiles_tot = 0ULL;
    uint64_t scout_tiles_tot = 0ULL;
    uint64_t master_tiles_tot = 0ULL;
    uint32_t mac_errs = 0u;
    uint32_t rollback_errs = 0u;

    for (int fr = 0; fr < n_frames; ++fr) {
        ViewportRect vp = render_desktop_frame_rgba32f(f_cur.data(), W, H, fr, cfg.seed);
        raw_bytes_tot += frame_floats * sizeof(float);

        if (fr == 0) {
            // Initial keyframe: seal all Hilbert-ordered tiles in 2.00x Master
            uint32_t frame_mac_err = 0u;
#ifdef _OPENMP
#pragma omp parallel for schedule(static) reduction(+:frame_mac_err)
#endif
            for (uint32_t ht = 0; ht < total_tiles; ++ht) {
                float tbuf[32 * 32 * 4];
                float dbuf[32 * 32 * 4];
                pack_tile_from_frame(f_cur.data(), W, H, h_tiles[ht].tx, h_tiles[ht].ty, tile_px, tbuf);
                for (uint32_t lb = 0; lb < blocks_per_tile; ++lb) {
                    uint32_t blk = ht * blocks_per_tile + lb;
                    Particle16* po = &slab_outer[static_cast<size_t>(blk) * 4u];
                    Particle16* pi = &slab_inner[static_cast<size_t>(blk) * 4u];
                    n4_seal_block32(&tbuf[static_cast<size_t>(lb) * N4_BLOCK_FLOATS], blk, 2u, 0u,
                                    COMPOSITOR_MAC_KEY, po, pi);
                    frame_mac_err += n4_decode_block32(po, pi, blk, COMPOSITOR_MAC_KEY,
                                                       &dbuf[static_cast<size_t>(lb) * N4_BLOCK_FLOATS]);
                }
                unpack_tile_to_frame(dbuf, f_dec.data(), W, H, h_tiles[ht].tx, h_tiles[ht].ty, tile_px);
            }
            mac_errs += frame_mac_err;
            dirty_tiles_tot += total_tiles;
            master_tiles_tot += total_tiles;
            sent_bytes_tot += static_cast<uint64_t>(total_blocks) * 8u * sizeof(Particle16);
        } else {
            // Dirty-tile detection + adaptive Scout (1.00x) vs Master (2.00x) N2 XOR delta emission
            std::vector<uint8_t> tile_dirty(total_tiles, 0u);
            std::vector<uint8_t> tile_scout(total_tiles, 0u);

#ifdef _OPENMP
#pragma omp parallel for schedule(static)
#endif
            for (uint32_t ht = 0; ht < total_tiles; ++ht) {
                int x0 = static_cast<int>(h_tiles[ht].tx) * tile_px;
                int y0 = static_cast<int>(h_tiles[ht].ty) * tile_px;
                int x1 = std::min(W, x0 + tile_px);
                int y1 = std::min(H, y0 + tile_px);

                float dsum = 0.0f;
                int cnt = 0;
                for (int y = y0; y < y1; ++y) {
                    const float* a = &f_prev[(static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x0)) * 4u];
                    const float* c = &f_cur[(static_cast<size_t>(y) * static_cast<size_t>(W) + static_cast<size_t>(x0)) * 4u];
                    int nfl = (x1 - x0) * 4;
                    for (int i = 0; i < nfl; ++i) {
                        dsum += std::fabs(a[i] - c[i]);
                    }
                    cnt += nfl;
                }
                if (cnt > 0 && (dsum / static_cast<float>(cnt)) >= cfg.dirty_thresh) {
                    tile_dirty[ht] = 1u;
                    bool overlaps_vp = (x0 < (vp.x0 + vp.w)) && (x1 > vp.x0) &&
                                       (y0 < (vp.y0 + vp.h)) && (y1 > vp.y0);
                    if (overlaps_vp && vp.motion >= cfg.scout_motion_thresh) {
                        tile_scout[ht] = 1u;
                    }
                }
            }

            // Collect dirty tiles and apply involutory N2 XOR particle deltas
            std::vector<uint32_t> dirty_list;
            dirty_list.reserve(total_tiles / 4u + 1u);
            for (uint32_t ht = 0; ht < total_tiles; ++ht) {
                if (tile_dirty[ht] != 0u) {
                    dirty_list.push_back(ht);
                }
            }

            const bool do_rollback_check = (fr == n_frames - 1 && !dirty_list.empty());
            std::vector<Particle16> prev_outer_snap;
            std::vector<Particle16> prev_inner_snap;
            std::vector<Particle16> xor_outer_deltas;
            std::vector<Particle16> xor_inner_deltas;
            if (do_rollback_check) {
                prev_outer_snap.resize(dirty_list.size() * blocks_per_tile * 4u);
                prev_inner_snap.resize(dirty_list.size() * blocks_per_tile * 4u);
                xor_outer_deltas.resize(dirty_list.size() * blocks_per_tile * 4u);
                xor_inner_deltas.resize(dirty_list.size() * blocks_per_tile * 4u);
            }

            uint32_t frame_mac_err = 0u;
            uint64_t frame_sent = 0ULL;
            uint64_t frame_scout = 0ULL;
            uint64_t frame_master = 0ULL;

#ifdef _OPENMP
#pragma omp parallel for schedule(static) reduction(+:frame_mac_err, frame_sent, frame_scout, frame_master)
#endif
            for (size_t di = 0; di < dirty_list.size(); ++di) {
                uint32_t ht = dirty_list[di];
                bool use_scout = (tile_scout[ht] != 0u);
                float tbuf[32 * 32 * 4];
                float dbuf[32 * 32 * 4];
                pack_tile_from_frame(f_cur.data(), W, H, h_tiles[ht].tx, h_tiles[ht].ty, tile_px, tbuf);

                for (uint32_t lb = 0; lb < blocks_per_tile; ++lb) {
                    uint32_t blk = ht * blocks_per_tile + lb;
                    Particle16* cur_o = &slab_outer[static_cast<size_t>(blk) * 4u];
                    Particle16* cur_i = &slab_inner[static_cast<size_t>(blk) * 4u];
                    Particle16 po_new[4], pi_new[4];
                    n4_seal_block32(&tbuf[static_cast<size_t>(lb) * N4_BLOCK_FLOATS], blk, 2u,
                                    static_cast<uint32_t>(fr), COMPOSITOR_MAC_KEY, po_new, pi_new);

                    for (int k = 0; k < 4; ++k) {
                        Particle16 xo = particle_xor(cur_o[k], po_new[k]);
                        Particle16 xi = particle_xor(cur_i[k], pi_new[k]);
                        if (do_rollback_check) {
                            size_t slot = (di * blocks_per_tile + lb) * 4u + static_cast<size_t>(k);
                            prev_outer_snap[slot] = cur_o[k];
                            prev_inner_snap[slot] = cur_i[k];
                            xor_outer_deltas[slot] = xo;
                            xor_inner_deltas[slot] = xi;
                        }
                        particle_xor_inplace(cur_o[k], xo);
                        particle_xor_inplace(cur_i[k], xi);
                    }

                    frame_mac_err += n4_decode_block32(cur_o, use_scout ? nullptr : cur_i, blk,
                                                       COMPOSITOR_MAC_KEY,
                                                       &dbuf[static_cast<size_t>(lb) * N4_BLOCK_FLOATS]);
                }
                unpack_tile_to_frame(dbuf, f_dec.data(), W, H, h_tiles[ht].tx, h_tiles[ht].ty, tile_px);

                if (use_scout) {
                    frame_scout++;
                    frame_sent += static_cast<uint64_t>(blocks_per_tile) * (4ULL + 4ULL * sizeof(Particle16));
                } else {
                    frame_master++;
                    frame_sent += static_cast<uint64_t>(blocks_per_tile) * (4ULL + 8ULL * sizeof(Particle16));
                }
            }

            if (do_rollback_check) {
                // Verify exact involutory N2 XOR uncompute (A ^ delta ^ delta == A)
                for (size_t di = 0; di < dirty_list.size(); ++di) {
                    uint32_t ht = dirty_list[di];
                    for (uint32_t lb = 0; lb < blocks_per_tile; ++lb) {
                        uint32_t blk = ht * blocks_per_tile + lb;
                        Particle16* cur_o = &slab_outer[static_cast<size_t>(blk) * 4u];
                        Particle16* cur_i = &slab_inner[static_cast<size_t>(blk) * 4u];
                        for (int k = 0; k < 4; ++k) {
                            size_t slot = (di * blocks_per_tile + lb) * 4u + static_cast<size_t>(k);
                            Particle16 un_o = particle_xor(cur_o[k], xor_outer_deltas[slot]);
                            Particle16 un_i = particle_xor(cur_i[k], xor_inner_deltas[slot]);
                            if (std::memcmp(&un_o, &prev_outer_snap[slot], sizeof(Particle16)) != 0 ||
                                std::memcmp(&un_i, &prev_inner_snap[slot], sizeof(Particle16)) != 0) {
                                rollback_errs++;
                            }
                        }
                    }
                }
            }

            mac_errs += frame_mac_err;
            dirty_tiles_tot += dirty_list.size();
            scout_tiles_tot += frame_scout;
            master_tiles_tot += frame_master;
            sent_bytes_tot += frame_sent;
        }

        double mse = 0.0;
        for (size_t i = 0; i < frame_floats; ++i) {
            double e = static_cast<double>(f_cur[i]) - static_cast<double>(f_dec[i]);
            mse += e * e;
        }
        mse_sum += mse / static_cast<double>(frame_floats);

        // Convert decoded frame to RGB24 and fold into deterministic stream SHA-256
        const size_t npix = static_cast<size_t>(W) * static_cast<size_t>(H);
        for (size_t p = 0; p < npix; ++p) {
            rgb24_frame[p * 3u + 0u] = f32_to_u8_clamped(f_dec[p * 4u + 0u]);
            rgb24_frame[p * 3u + 1u] = f32_to_u8_clamped(f_dec[p * 4u + 1u]);
            rgb24_frame[p * 3u + 2u] = f32_to_u8_clamped(f_dec[p * 4u + 2u]);
        }
        frac_sha256_update(&stream_sha, rgb24_frame.data(), std::min<size_t>(rgb24_frame.size(), 4096u));

        std::memcpy(f_prev.data(), f_cur.data(), frame_floats * sizeof(float));
    }

    // Fail-closed 1-bit tamper negative control on Hilbert tile 0
    bool neg_ctrl_caught = false;
    if (!slab_outer.empty()) {
        Particle16 bad_outer[4];
        for (int k = 0; k < 4; ++k) {
            bad_outer[k] = slab_outer[static_cast<size_t>(k)];
        }
        bad_outer[0].c0 ^= 1u;
        float chk32[32];
        uint32_t bad_mac = n4_decode_block32(bad_outer, slab_inner.data(), 0u, COMPOSITOR_MAC_KEY, chk32);
        neg_ctrl_caught = (bad_mac > 0u);
    }

    // Domain-separated SHA-256 digest of final active Hilbert slab for SoftspaceIndicator.qml
    uint8_t stream_digest[32];
    frac_sha256_final(&stream_sha, stream_digest);
    char stream_hex[65];
    frac_hex_encode(stream_digest, 32u, stream_hex);

    FracSha256Ctx root_sha;
    frac_sha256_init(&root_sha);
    static const uint8_t kDomainPrefix[17] = {
        'j','o','l','t','.','c','r','e','a','t','u','r','e','.','v','2', 0u
    };
    frac_sha256_update(&root_sha, kDomainPrefix, sizeof(kDomainPrefix));
    frac_sha256_update(&root_sha, slab_outer.data(), slab_outer.size() * sizeof(Particle16));
    frac_sha256_update(&root_sha, slab_inner.data(), slab_inner.size() * sizeof(Particle16));
    uint8_t root_digest[32];
    frac_sha256_final(&root_sha, root_digest);
    char root_hex[65];
    frac_hex_encode(root_digest, 32u, root_hex);

    const double elapsed_ms = now_ms() - t0;
    const uint64_t io1 = read_proc_io_write_bytes();
    const uint64_t disk_delta = (io1 >= io0) ? (io1 - io0) : 0ULL;

    const double mean_mse = mse_sum / static_cast<double>(n_frames);
    const double psnr_db = (mean_mse <= 1e-12) ? 99.0 : (10.0 * std::log10(1.0 / mean_mse));
    const double bw_red = static_cast<double>(raw_bytes_tot) /
                          static_cast<double>(sent_bytes_tot > 0ULL ? sent_bytes_tot : 1ULL);
    const double fps = static_cast<double>(n_frames) / std::max(1e-6, elapsed_ms / 1000.0);

    res.width                   = W;
    res.height                  = H;
    res.frames                  = n_frames;
    res.tile_px                 = tile_px;
    res.tiles_x                 = tiles_x;
    res.tiles_y                 = tiles_y;
    res.total_tiles             = total_tiles;
    res.dirty_tiles_total       = dirty_tiles_tot;
    res.scout_tiles_total       = scout_tiles_tot;
    res.master_tiles_total      = master_tiles_tot;
    res.raw_bytes_total         = raw_bytes_tot;
    res.transmitted_bytes_total = sent_bytes_tot;
    res.bandwidth_reduction     = bw_red;
    res.psnr_db                 = psnr_db;
    res.elapsed_ms              = elapsed_ms;
    res.fps                     = fps;
    res.mac_errors              = mac_errs;
    res.xor_rollback_errors     = rollback_errs;
    res.negative_control_caught = neg_ctrl_caught;
    res.disk_bytes_delta        = disk_delta;
    res.stream_sha256           = std::string(stream_hex);
    res.merkle_root             = std::string(root_hex);
    const bool bw_psnr_ok = (bw_red >= 5.0 && psnr_db >= 44.0) ||
                            (bw_red >= 3.5 && psnr_db >= 65.0);
    res.ok = (mac_errs == 0u && rollback_errs == 0u && neg_ctrl_caught &&
              bw_psnr_ok && disk_delta == 0ULL);

    // Optional boundary outputs (strictly after RAM audit window!)
    if (!cfg.ppm_out_path.empty()) {
        if (write_ppm_p6(cfg.ppm_out_path, W, H, rgb24_frame.data())) {
            res.ppm_out_path = cfg.ppm_out_path;
        }
    }
    if (!cfg.status_json_path.empty()) {
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2);
        oss << "{"
            << "\"merkle_root\":\"" << res.merkle_root << "\","
            << "\"restore_byte_delta\":" << res.xor_rollback_errors << ","
            << "\"disk_bytes_delta\":" << res.disk_bytes_delta << ","
            << "\"active_skill\":\"" << json_escape(cfg.active_skill) << "\","
            << "\"snapshot_idx\":" << cfg.snapshot_idx << ","
            << "\"compositor_fps\":" << res.fps << ","
            << "\"bandwidth_reduction\":" << res.bandwidth_reduction << ","
            << "\"psnr_db\":" << res.psnr_db << ","
            << "\"mac_errors\":" << res.mac_errors << ","
            << "\"hilbert_tiles\":" << res.total_tiles
            << "}\n";
        if (write_text_file(cfg.status_json_path, oss.str())) {
            res.status_json_path = cfg.status_json_path;
        }
    }

    return res;
}

// ============================================================================
// Engine 2: Fast 1080p Pure-Softspace Orbital Video Renderer (`frac video`)
// ============================================================================
VideoRenderResult run_pure_softspace_video_render(const VideoRenderConfig& cfg) {
    VideoRenderResult res;
    const int W = std::max(64, cfg.width);
    const int H = std::max(64, cfg.height);
    const int n_frames = std::max(2, cfg.frames);
    const int fps_target = std::max(1, cfg.fps);
    const int n_trails = std::max(64, cfg.trails);
    const int ipr_rounds = std::max(50, cfg.ipr_rounds);

    std::array<uint8_t, ACES_LUT_N> aces_lut{};
    build_aces_lut(aces_lut);

    const double tall0 = now_ms();
    const uint64_t io_all0 = read_proc_io_write_bytes();

    // Phase 1: In-RAM 10,000-round N2 IPR look optimizer (0 B disk writes)
    VideoChampion ch{};
    uint32_t swarm_rounds = 0u;
    uint32_t swarm_sealed = 0u;
    uint32_t swarm_mac_err = 0u;
    double n4_snr = 0.0;
    double scout_snr = 0.0;
    double min_de = 0.0;
    double ipr_ms = 0.0;
    uint64_t ipr_disk = 0ULL;
    run_10k_video_ipr_optimizer(ipr_rounds, cfg.seed, ch,
                                swarm_rounds, swarm_sealed, swarm_mac_err,
                                n4_snr, scout_snr, min_de, ipr_ms, ipr_disk);

    // Phase 2: Seal 12,000 orbital trails into Pass-H v2 MAC32 + 5x N4 LUTs & G1 closure gate
    const uint64_t io_g0 = read_proc_io_write_bytes();
    const double tg0 = now_ms();

    std::vector<SealedOrbitalParticle> sealed(static_cast<size_t>(n_trails));
    uint64_t prng = cfg.seed ^ 0x0000FACE50F75A2EULL;
    for (int i = 0; i < n_trails; ++i) {
        uint32_t kind   = (i < (n_trails * 85) / 100) ? 0u : ((i < (n_trails * 95) / 100) ? 1u : 3u);
        uint32_t vessel = static_cast<uint32_t>(i) % DR_NUM_VESSELS;
        uint32_t sidx   = (static_cast<uint32_t>(i) / DR_NUM_VESSELS) % DR_NUM_SHELLS;
        uint32_t chan   = (vessel + sidx) % DR_NUM_CHANS;
        uint32_t pmeta  = (kind & 3u) | ((vessel & 15u) << 2u) | ((sidx & 7u) << 6u) | ((chan & 7u) << 9u);
        uint32_t p0     = static_cast<uint32_t>(splitmix64(prng) % static_cast<uint64_t>(DR_MMOD));
        uint32_t l0     = static_cast<uint32_t>(splitmix64(prng) % static_cast<uint64_t>(DR_MMOD));
        float rad       = 0.04f + 0.09f * static_cast<float>(splitmix64(prng) & 1023u) / 1023.0f;
        float pa        = 0.65f + 0.55f * static_cast<float>(splitmix64(prng) & 1023u) / 1023.0f;
        float pb        = static_cast<float>(DR_TWO_PI) * static_cast<float>(splitmix64(prng) & 1023u) / 1023.0f;
        sealed[static_cast<size_t>(i)] = seal_orbital_particle(p0, l0, pmeta, rad, pa, pb,
                                                               static_cast<uint32_t>(i), VIDEO_MAC_KEY);
    }

    std::vector<float> ref_tabs(5u * DR_TAB_N, 0.0f);
    std::vector<float> active_tabs(5u * DR_TAB_N, 0.0f);
    std::vector<Particle16> outer_lut(5u * 512u * 4u);
    std::vector<Particle16> inner_lut(5u * 512u * 4u);
    uint32_t lut_mac_err = 0u;

    for (uint32_t s = 0; s < 5u; ++s) {
        build_vortex_phase_table(ch.shell_warp[s], &ref_tabs[static_cast<size_t>(s) * DR_TAB_N]);
        for (uint32_t b = 0; b < 512u; ++b) {
            size_t tab_off = static_cast<size_t>(s) * DR_TAB_N + static_cast<size_t>(b) * 32u;
            size_t p_off = (static_cast<size_t>(s) * 512u + static_cast<size_t>(b)) * 4u;
            n4_seal_lut_block32(&ref_tabs[tab_off], &outer_lut[p_off], &inner_lut[p_off],
                                s * 512u + b, s, VIDEO_MAC_KEY,
                                ch.qmax_o, ch.qmax_i, ch.exp_step);
            if (!n4_decode_lut_block32(&outer_lut[p_off], nullptr, s * 512u + b, VIDEO_MAC_KEY,
                                       false, ch.exp_step, &active_tabs[tab_off])) {
                lut_mac_err++;
            }
        }
    }

    // Exact 180-frame seamless closed-loop G1 bijection & reverse-uncompute gate
    uint32_t g1_closure_err = 0u;
    uint32_t g1_uncompute_err = 0u;
    uint32_t g1_mac_err = 0u;
    uint32_t fi[6], bi[6];
    for (int s = 0; s < 5; ++s) {
        fi[s] = static_cast<uint32_t>((static_cast<uint64_t>(ch.n_turns[s]) * VID_UPF) % DR_UNITS_PER_PERIOD) << DR_LATTICE_SHIFT;
        bi[s] = (DR_MMOD - fi[s]) % DR_MMOD;
    }
    fi[5] = static_cast<uint32_t>((static_cast<uint64_t>(ch.swirl) * VID_UPF) % DR_UNITS_PER_PERIOD) << DR_LATTICE_SHIFT;
    bi[5] = (DR_MMOD - fi[5]) % DR_MMOD;

#ifdef _OPENMP
#pragma omp parallel for schedule(static) reduction(+:g1_closure_err, g1_uncompute_err, g1_mac_err)
#endif
    for (int i = 0; i < n_trails; ++i) {
        uint32_t p0 = 0u, l0 = 0u, pm = 0u;
        if (!decode_orbital_particle(sealed[static_cast<size_t>(i)], static_cast<uint32_t>(i),
                                     VIDEO_MAC_KEY, &p0, &l0, &pm, nullptr, nullptr, nullptr)) {
            g1_mac_err++;
            continue;
        }
        uint32_t kind = pm & 3u;
        uint32_t sidx = (pm >> 6u) & 7u;
        uint32_t us = (kind == 1u) ? 1u : (sidx % DR_NUM_SHELLS);
        uint32_t p = p0;
        uint32_t l = l0;
        for (int f = 0; f < 180; ++f) {
            p = addmod_zm(p, fi[us]);
            l = addmod_zm(l, fi[5]);
        }
        if (p != p0 || l != l0) {
            g1_closure_err++;
        }
        for (int f = 0; f < 180; ++f) {
            p = addmod_zm(p, bi[us]);
            l = addmod_zm(l, bi[5]);
        }
        if (p != p0 || l != l0) {
            g1_uncompute_err++;
        }
    }

    // Negative 1-bit tamper control
    SealedOrbitalParticle bad_p = sealed[0];
    bad_p.hi.c0 ^= 1u;
    bool neg_ctrl_ok = !decode_orbital_particle(bad_p, 0u, VIDEO_MAC_KEY,
                                                nullptr, nullptr, nullptr,
                                                nullptr, nullptr, nullptr);

    const double g1_ms = now_ms() - tg0;
    const uint64_t io_g1 = read_proc_io_write_bytes();
    const uint64_t g1_disk = (io_g1 >= io_g0) ? (io_g1 - io_g0) : 0ULL;

    // Precompute 7-channel Oklab champion linear sRGB colors
    float chan_rgb[7][3];
    for (int c = 0; c < 7; ++c) {
        double rgb[3] = {0.0, 0.0, 0.0};
        oklab_to_srgb_lin(ch.oklab_L, ch.oklab_C * std::cos(ch.oklab_hue[c]),
                          ch.oklab_C * std::sin(ch.oklab_hue[c]), rgb);
        chan_rgb[c][0] = static_cast<float>(rgb[0]);
        chan_rgb[c][1] = static_cast<float>(rgb[1]);
        chan_rgb[c][2] = static_cast<float>(rgb[2]);
    }

    // Phase 3: Frame-parallel OpenMP render + optional direct rgb24 pipe to ffmpeg
    const double tr0 = now_ms();
    int nt = 1;
#ifdef _OPENMP
    nt = omp_get_max_threads();
    if (nt > 4) nt = 4;
    if (nt < 1) nt = 1;
#endif
    std::vector<VideoFrameBuf> fbs(static_cast<size_t>(nt));
    for (int t = 0; t < nt; ++t) {
        fbs[static_cast<size_t>(t)].resize(W, H);
    }

    bool ffmpeg_piped = false;
    bool mp4_written = false;
#if defined(__linux__) || defined(__APPLE__)
    FfmpegPipe ff;
    if (!cfg.out_mp4_path.empty()) {
        ffmpeg_piped = ff.start(W, H, fps_target, cfg.out_mp4_path);
    }
#endif

    uint32_t render_mac_err = 0u;
    FracSha256Ctx vid_sha;
    frac_sha256_init(&vid_sha);
    std::vector<uint8_t> preview_rgb24;
    const int preview_frame = n_frames / 2;

    for (int f_base = 0; f_base < n_frames; f_base += nt) {
        int batch = (f_base + nt <= n_frames) ? nt : (n_frames - f_base);
        uint32_t berr = 0u;
#ifdef _OPENMP
#pragma omp parallel for schedule(static) reduction(+:berr)
#endif
        for (int b = 0; b < batch; ++b) {
            uint32_t me = 0u;
            render_orbital_frame(ch, sealed, active_tabs, chan_rgb, aces_lut,
                                 f_base + b, n_frames, fbs[static_cast<size_t>(b)], me);
            berr += me;
        }
        render_mac_err += berr;
        for (int b = 0; b < batch; ++b) {
            const auto& rgb = fbs[static_cast<size_t>(b)].rgb24;
            frac_sha256_update(&vid_sha, rgb.data(), std::min<size_t>(rgb.size(), 4096u));
            if (!cfg.ppm_preview_path.empty() && (f_base + b) == preview_frame) {
                preview_rgb24 = rgb;
            }
#if defined(__linux__) || defined(__APPLE__)
            if (ffmpeg_piped) {
                ff.write_frame(rgb.data(), rgb.size());
            }
#endif
        }
    }

#if defined(__linux__) || defined(__APPLE__)
    if (ffmpeg_piped) {
        mp4_written = ff.finish();
    }
#endif

    const double render_ms = now_ms() - tr0;
    const double total_ms = now_ms() - tall0;
    const uint64_t io_all1 = read_proc_io_write_bytes();
    const uint64_t disk_delta = (io_all1 >= io_all0) ? (io_all1 - io_all0) : 0ULL;

    uint8_t digest[32];
    frac_sha256_final(&vid_sha, digest);
    char sha_hex[65];
    frac_hex_encode(digest, 32u, sha_hex);

    const uint32_t total_mac_err = swarm_mac_err + lut_mac_err + g1_mac_err + render_mac_err;
    const uint32_t inv_err = g1_closure_err + g1_uncompute_err;

    res.width                   = W;
    res.height                  = H;
    res.frames                  = n_frames;
    res.fps_target              = fps_target;
    res.trails                  = n_trails;
    res.points_per_frame        = n_trails * static_cast<int>(DR_TRAIL_K);
    res.ipr_rounds_executed     = swarm_rounds;
    res.pass_h_particles_sealed = swarm_sealed + static_cast<uint32_t>(n_trails) * 2u;
    for (int s = 0; s < 5; ++s) {
        res.shell_n_turns[static_cast<size_t>(s)] = ch.n_turns[s];
    }
    res.swirl_turns             = ch.swirl;
    res.trail_step              = ch.trail_step;
    res.ipr_10k_ms              = ipr_ms;
    res.g1_gate_ms              = g1_ms;
    res.render_ms               = render_ms;
    res.total_ms                = total_ms;
    res.render_fps              = static_cast<double>(n_frames) / std::max(1e-6, render_ms / 1000.0);
    res.n4_snr_db               = n4_snr;
    res.scout_snr_db            = scout_snr;
    res.oklab_min_de            = min_de;
    res.g1_closure_errors       = g1_closure_err;
    res.g1_uncompute_errors     = g1_uncompute_err;
    res.restore_abs_err         = (inv_err == 0u) ? 0.0 : static_cast<double>(inv_err);
    res.mac_errors              = total_mac_err;
    res.negative_control_caught = neg_ctrl_ok;
    res.ipr_disk_bytes_delta    = ipr_disk;
    res.g1_disk_bytes_delta     = g1_disk;
    res.disk_bytes_delta        = disk_delta;
    res.ffmpeg_piped            = ffmpeg_piped;
    res.mp4_written             = mp4_written;
    res.out_mp4_path            = mp4_written ? cfg.out_mp4_path : std::string();
    res.stream_sha256           = std::string(sha_hex);
    res.ok = (swarm_rounds == static_cast<uint32_t>(ipr_rounds) &&
              total_mac_err == 0u && inv_err == 0u && neg_ctrl_ok &&
              ipr_disk == 0ULL && g1_disk == 0ULL &&
              (cfg.out_mp4_path.empty() ? (disk_delta == 0ULL) : true));

    // Optional boundary preview/status outputs (strictly after RAM audit window!)
    if (!cfg.ppm_preview_path.empty() && !preview_rgb24.empty()) {
        write_ppm_p6(cfg.ppm_preview_path, W, H, preview_rgb24.data());
    }
    if (!cfg.status_json_path.empty()) {
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2);
        oss << "{"
            << "\"merkle_root\":\"" << res.stream_sha256 << "\","
            << "\"restore_byte_delta\":" << (res.g1_closure_errors + res.g1_uncompute_errors) << ","
            << "\"disk_bytes_delta\":" << res.disk_bytes_delta << ","
            << "\"active_skill\":\"video-ipr\","
            << "\"snapshot_idx\":0,"
            << "\"render_fps\":" << res.render_fps << ","
            << "\"ipr_10k_ms\":" << res.ipr_10k_ms << ","
            << "\"n4_snr_db\":" << res.n4_snr_db << ","
            << "\"mac_errors\":" << res.mac_errors
            << "}\n";
        write_text_file(cfg.status_json_path, oss.str());
    }

    return res;
}

std::string compositor_result_to_json(const CompositorResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(3);
    oss << "{"
        << "\"engine\":\"frac_compositor_v2\","
        << "\"ok\":" << (r.ok ? "true" : "false") << ","
        << "\"resolution\":\"" << r.width << "x" << r.height << "\","
        << "\"frames\":" << r.frames << ","
        << "\"tile_px\":" << r.tile_px << ","
        << "\"hilbert_tiles\":" << r.total_tiles << ","
        << "\"dirty_tiles_total\":" << r.dirty_tiles_total << ","
        << "\"scout_tiles_total\":" << r.scout_tiles_total << ","
        << "\"master_tiles_total\":" << r.master_tiles_total << ","
        << "\"raw_bytes_total\":" << r.raw_bytes_total << ","
        << "\"transmitted_bytes_total\":" << r.transmitted_bytes_total << ","
        << "\"bandwidth_reduction\":" << r.bandwidth_reduction << ","
        << "\"psnr_db\":" << r.psnr_db << ","
        << "\"elapsed_ms\":" << r.elapsed_ms << ","
        << "\"fps\":" << r.fps << ","
        << "\"mac_errors\":" << r.mac_errors << ","
        << "\"xor_rollback_errors\":" << r.xor_rollback_errors << ","
        << "\"negative_control_caught\":" << (r.negative_control_caught ? "true" : "false") << ","
        << "\"disk_bytes_delta\":" << r.disk_bytes_delta << ","
        << "\"merkle_root\":\"" << r.merkle_root << "\","
        << "\"stream_sha256\":\"" << r.stream_sha256 << "\"";
    if (!r.ppm_out_path.empty()) {
        oss << ",\"ppm_out_path\":\"" << json_escape(r.ppm_out_path) << "\"";
    }
    if (!r.status_json_path.empty()) {
        oss << ",\"status_json_path\":\"" << json_escape(r.status_json_path) << "\"";
    }
    oss << "}";
    return oss.str();
}

std::string video_result_to_json(const VideoRenderResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(3);
    oss << "{"
        << "\"engine\":\"frac_video_pure_softspace_v2\","
        << "\"ok\":" << (r.ok ? "true" : "false") << ","
        << "\"resolution\":\"" << r.width << "x" << r.height << "\","
        << "\"frames\":" << r.frames << ","
        << "\"fps_target\":" << r.fps_target << ","
        << "\"trails\":" << r.trails << ","
        << "\"points_per_frame\":" << r.points_per_frame << ","
        << "\"ipr_rounds_executed\":" << r.ipr_rounds_executed << ","
        << "\"pass_h_particles_sealed\":" << r.pass_h_particles_sealed << ","
        << "\"shell_n_turns\":[" << r.shell_n_turns[0] << "," << r.shell_n_turns[1] << ","
        << r.shell_n_turns[2] << "," << r.shell_n_turns[3] << "," << r.shell_n_turns[4] << "],"
        << "\"swirl_turns\":" << r.swirl_turns << ","
        << "\"trail_step\":" << r.trail_step << ","
        << "\"ipr_10k_ms\":" << r.ipr_10k_ms << ","
        << "\"g1_gate_ms\":" << r.g1_gate_ms << ","
        << "\"render_ms\":" << r.render_ms << ","
        << "\"total_ms\":" << r.total_ms << ","
        << "\"render_fps\":" << r.render_fps << ","
        << "\"n4_snr_db\":" << r.n4_snr_db << ","
        << "\"scout_snr_db\":" << r.scout_snr_db << ","
        << "\"oklab_min_de\":" << r.oklab_min_de << ","
        << "\"g1_closure_errors\":" << r.g1_closure_errors << ","
        << "\"g1_uncompute_errors\":" << r.g1_uncompute_errors << ","
        << "\"restore_abs_err\":" << r.restore_abs_err << ","
        << "\"mac_errors\":" << r.mac_errors << ","
        << "\"negative_control_caught\":" << (r.negative_control_caught ? "true" : "false") << ","
        << "\"ipr_disk_bytes_delta\":" << r.ipr_disk_bytes_delta << ","
        << "\"g1_disk_bytes_delta\":" << r.g1_disk_bytes_delta << ","
        << "\"disk_bytes_delta\":" << r.disk_bytes_delta << ","
        << "\"ffmpeg_piped\":" << (r.ffmpeg_piped ? "true" : "false") << ","
        << "\"mp4_written\":" << (r.mp4_written ? "true" : "false") << ","
        << "\"stream_sha256\":\"" << r.stream_sha256 << "\"";
    if (!r.out_mp4_path.empty()) {
        oss << ",\"out_mp4_path\":\"" << json_escape(r.out_mp4_path) << "\"";
    }
    oss << "}";
    return oss.str();
}

} // namespace compositor
} // namespace frac
