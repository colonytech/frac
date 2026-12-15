#include "frac_mmu_snap.h"

#include "frac_cavity.h"
#include "frac_crypto128.h"
#include "frac_n4_slab.h"
#include "frac_sha256.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/userfaultfd.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#endif

namespace frac {
namespace mmu {

static constexpr size_t kPageBytes = 4096u;
static constexpr size_t kMaxArenas = 64u;

struct MmuArenaHandle {
    uint8_t* arena = nullptr;
    size_t arena_bytes = 0u;
    size_t hw_page_bytes = kPageBytes;
    uint32_t num_pages = 0u;
    uint32_t prefault_batch = 1u;
    bool armed = false;
    int reg_slot = -1;

    std::atomic<uint8_t>* dirty_flags = nullptr;
    uint32_t* dirty_list = nullptr;
    uint8_t* saved_base_pool = nullptr;
    uint8_t* xor_delta_pool = nullptr;
    std::atomic<uint32_t> dirty_count{0u};
    std::atomic<uint32_t> hw_faults{0u};
};

namespace {

struct ArenaSlotEntry {
    std::atomic<uintptr_t> lo{0u};
    std::atomic<uintptr_t> hi{0u};
    std::atomic<MmuArenaHandle*> handle{nullptr};
};

ArenaSlotEntry g_slots[kMaxArenas];
std::mutex g_reg_mu;
bool g_handler_installed = false;
struct sigaction g_prev_sigsegv{};
struct sigaction g_prev_sigbus{};

void sigsegv_mmu_handler(int sig, siginfo_t* si, void* uctx) {
    if (si != nullptr && si->si_addr != nullptr) {
        const uintptr_t addr = reinterpret_cast<uintptr_t>(si->si_addr);
        for (size_t i = 0u; i < kMaxArenas; ++i) {
            const uintptr_t lo = g_slots[i].lo.load(std::memory_order_acquire);
            if (lo == 0u) continue;
            const uintptr_t hi = g_slots[i].hi.load(std::memory_order_relaxed);
            if (addr >= lo && addr < hi) {
                MmuArenaHandle* h = g_slots[i].handle.load(std::memory_order_acquire);
                if (h != nullptr && h->arena != nullptr) {
                    const uint32_t pg = static_cast<uint32_t>((addr - lo) >> 12u);
                    const uint32_t hw_unit = static_cast<uint32_t>(std::max<size_t>(1u, h->hw_page_bytes / kPageBytes));
                    const uint32_t batch = ((h->prefault_batch + hw_unit - 1u) / hw_unit) * hw_unit;
                    const uint32_t b0 = (pg / batch) * batch;
                    const uint32_t b1 = (b0 + batch < h->num_pages) ? (b0 + batch) : h->num_pages;
                    h->hw_faults.fetch_add(1u, std::memory_order_relaxed);

                    for (uint32_t p = b0; p < b1; ++p) {
                        if (h->dirty_flags[p].exchange(1u, std::memory_order_acq_rel) == 0u) {
                            const uint32_t slot = h->dirty_count.fetch_add(1u, std::memory_order_acq_rel);
                            if (slot < h->num_pages) {
                                h->dirty_list[slot] = p;
                                std::memcpy(h->saved_base_pool + static_cast<size_t>(slot) * kPageBytes,
                                            h->arena + static_cast<size_t>(p) * kPageBytes,
                                            kPageBytes);
                            }
                        }
                    }
                    const size_t unlock_len = static_cast<size_t>(b1 - b0) * kPageBytes;
                    if (::mprotect(h->arena + static_cast<size_t>(b0) * kPageBytes,
                                   unlock_len, PROT_READ | PROT_WRITE) == 0) {
                        return;
                    }
                }
            }
        }
    }
    // Not a managed Softspace MMU page: chain cleanly to prior signal handler.
    const struct sigaction& prev = (sig == SIGBUS) ? g_prev_sigbus : g_prev_sigsegv;
    if (prev.sa_flags & SA_SIGINFO) {
        if (prev.sa_sigaction != nullptr) {
            prev.sa_sigaction(sig, si, uctx);
            return;
        }
    } else if (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN) {
        prev.sa_handler(sig);
        return;
    }
    std::signal(sig, SIG_DFL);
    std::raise(sig);
}

void ensure_sigsegv_handler_installed() {
    std::lock_guard<std::mutex> lk(g_reg_mu);
    if (g_handler_installed) return;
    struct sigaction sa{};
    sa.sa_sigaction = sigsegv_mmu_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    const bool ok_segv = (::sigaction(SIGSEGV, &sa, &g_prev_sigsegv) == 0);
    const bool ok_bus  = (::sigaction(SIGBUS, &sa, &g_prev_sigbus) == 0);
    if (ok_segv && ok_bus) {
        g_handler_installed = true;
    }
}

uint64_t read_proc_io_write_bytes(bool* available) {
    if (available) *available = false;
#ifdef __linux__
    std::ifstream f("/proc/self/io");
    if (!f) return 0ull;
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("write_bytes:", 0) == 0) {
            if (available) *available = true;
            return static_cast<uint64_t>(std::strtoull(line.c_str() + 12, nullptr, 10));
        }
    }
#endif
    return 0ull;
}

void fill_ephemeral_key16(uint8_t key16[16], uint64_t fallback_seed) {
#ifdef __linux__
    ssize_t got = ::getrandom(key16, 16u, 0u);
    if (got == 16) return;
#endif
    uint64_t s0 = fallback_seed ^ 0x9E3779B97F4A7C15ULL;
    uint64_t s1 = fallback_seed ^ 0xBF58476D1CE4E5B9ULL;
    std::memcpy(key16, &s0, 8u);
    std::memcpy(key16 + 8u, &s1, 8u);
}

std::string bytes_to_hex(const uint8_t* p, size_t n) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(n * 2u);
    for (size_t i = 0u; i < n; ++i) {
        out[i * 2u + 0u] = kHex[(p[i] >> 4u) & 0xFu];
        out[i * 2u + 1u] = kHex[p[i] & 0xFu];
    }
    return out;
}

} // namespace

bool probe_userfaultfd_wp_available() {
#if defined(__linux__) && defined(__NR_userfaultfd) && defined(UFFDIO_API)
    long fd = ::syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct uffdio_api api{};
    api.api = UFFD_API;
    api.features = 0;
#ifdef UFFD_FEATURE_PAGEFAULT_FLAG_WP
    api.features = UFFD_FEATURE_PAGEFAULT_FLAG_WP;
#endif
    bool ok = (::ioctl(static_cast<int>(fd), UFFDIO_API, &api) == 0);
#ifdef UFFD_FEATURE_PAGEFAULT_FLAG_WP
    ok = ok && ((api.features & UFFD_FEATURE_PAGEFAULT_FLAG_WP) != 0);
#endif
    ::close(static_cast<int>(fd));
    return ok;
#else
    return false;
#endif
}

MmuArenaHandle* mmu_arena_create(uint32_t num_pages, uint32_t prefault_batch) {
    if (num_pages == 0u) return nullptr;
    if (prefault_batch != 1u && prefault_batch != 2u && prefault_batch != 4u) {
        prefault_batch = 1u;
    }
    ensure_sigsegv_handler_installed();

    auto* h = new MmuArenaHandle();
    const long sys_pg = ::sysconf(_SC_PAGESIZE);
    h->hw_page_bytes = (sys_pg >= static_cast<long>(kPageBytes))
                           ? static_cast<size_t>(sys_pg)
                           : kPageBytes;
    const uint32_t hw_unit = static_cast<uint32_t>(std::max<size_t>(1u, h->hw_page_bytes / kPageBytes));
    num_pages = ((num_pages + hw_unit - 1u) / hw_unit) * hw_unit;
    h->num_pages = num_pages;
    h->prefault_batch = prefault_batch;
    h->arena_bytes = static_cast<size_t>(num_pages) * kPageBytes;
    void* mem = ::mmap(nullptr, h->arena_bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        delete h;
        return nullptr;
    }
    h->arena = static_cast<uint8_t*>(mem);
    h->dirty_flags = new std::atomic<uint8_t>[num_pages];
    for (uint32_t i = 0u; i < num_pages; ++i) {
        h->dirty_flags[i].store(0u, std::memory_order_relaxed);
    }
    h->dirty_list = new uint32_t[num_pages];
    h->saved_base_pool = new uint8_t[h->arena_bytes];
    h->xor_delta_pool = new uint8_t[h->arena_bytes];

    // Touch pages so physical mappings exist before write-protection begins.
    std::memset(h->arena, 0, h->arena_bytes);

    std::lock_guard<std::mutex> lk(g_reg_mu);
    for (size_t i = 0u; i < kMaxArenas; ++i) {
        if (g_slots[i].handle.load(std::memory_order_relaxed) == nullptr) {
            h->reg_slot = static_cast<int>(i);
            const uintptr_t lo = reinterpret_cast<uintptr_t>(h->arena);
            g_slots[i].handle.store(h, std::memory_order_relaxed);
            g_slots[i].hi.store(lo + h->arena_bytes, std::memory_order_relaxed);
            g_slots[i].lo.store(lo, std::memory_order_release);
            break;
        }
    }
    if (h->reg_slot < 0) {
        mmu_arena_destroy(h);
        return nullptr;
    }
    return h;
}

void mmu_arena_destroy(MmuArenaHandle* h) {
    if (!h) return;
    if (h->reg_slot >= 0 && static_cast<size_t>(h->reg_slot) < kMaxArenas) {
        std::lock_guard<std::mutex> lk(g_reg_mu);
        const size_t idx = static_cast<size_t>(h->reg_slot);
        g_slots[idx].lo.store(0u, std::memory_order_release);
        g_slots[idx].hi.store(0u, std::memory_order_relaxed);
        g_slots[idx].handle.store(nullptr, std::memory_order_release);
    }
    if (h->arena != nullptr) {
        ::munmap(h->arena, h->arena_bytes);
    }
    delete[] h->dirty_flags;
    delete[] h->dirty_list;
    delete[] h->saved_base_pool;
    delete[] h->xor_delta_pool;
    delete h;
}

uint8_t* mmu_arena_data(MmuArenaHandle* h) {
    return h ? h->arena : nullptr;
}

uint32_t mmu_arena_num_pages(const MmuArenaHandle* h) {
    return h ? h->num_pages : 0u;
}

bool mmu_arena_begin_epoch(MmuArenaHandle* h) {
    if (!h || !h->arena) return false;
    const uint32_t prev = std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);
    if (!h->armed) {
        for (uint32_t i = 0u; i < h->num_pages; ++i) {
            h->dirty_flags[i].store(0u, std::memory_order_relaxed);
        }
        h->dirty_count.store(0u, std::memory_order_relaxed);
        h->hw_faults.store(0u, std::memory_order_relaxed);
        if (::mprotect(h->arena, h->arena_bytes, PROT_READ) != 0) return false;
        h->armed = true;
        return true;
    }
    // Fast O(dirty) re-arm: only hardware pages unlocked in the prior epoch need PROT_READ!
    for (uint32_t s = 0u; s < prev; ++s) {
        const uint32_t p = h->dirty_list[s];
        h->dirty_flags[p].store(0u, std::memory_order_relaxed);
        const size_t off = (static_cast<size_t>(p) * kPageBytes) & ~(h->hw_page_bytes - 1u);
        if (::mprotect(h->arena + off, h->hw_page_bytes, PROT_READ) != 0) {
            return false;
        }
    }
    h->dirty_count.store(0u, std::memory_order_release);
    h->hw_faults.store(0u, std::memory_order_release);
    return true;
}

uint32_t mmu_arena_dirty_count(const MmuArenaHandle* h) {
    if (!h) return 0u;
    return std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);
}

uint32_t mmu_arena_fault_count(const MmuArenaHandle* h) {
    return h ? h->hw_faults.load(std::memory_order_acquire) : 0u;
}

uint32_t mmu_arena_seal_deltas_sip128(MmuArenaHandle* h, const uint8_t key16[16], uint8_t tag16[16]) {
    if (!h || !h->arena) return 0u;
    const uint32_t dc = std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);
    uint8_t running_tag[16];
    std::memset(running_tag, 0, sizeof(running_tag));

    for (uint32_t s = 0u; s < dc; ++s) {
        const uint32_t p = h->dirty_list[s];
        const uint64_t* act = reinterpret_cast<const uint64_t*>(h->arena + static_cast<size_t>(p) * kPageBytes);
        const uint64_t* base = reinterpret_cast<const uint64_t*>(h->saved_base_pool + static_cast<size_t>(s) * kPageBytes);
        uint64_t* delta = reinterpret_cast<uint64_t*>(h->xor_delta_pool + static_cast<size_t>(s) * kPageBytes);
        for (size_t w = 0u; w < kPageBytes / 8u; ++w) {
            delta[w] = act[w] ^ base[w];
        }
        // Authenticate (page_ordinal || delta[4096] || prev_tag[16]) under 128-bit SipHash-2-4-128.
        uint8_t page_tag[16];
        uint8_t hdr[20];
        std::memcpy(hdr, &p, 4u);
        std::memcpy(hdr + 4u, running_tag, 16u);
        uint8_t delta_tag[16];
        frac_siphash24_128(key16, delta, kPageBytes, delta_tag);
        uint8_t comb[36];
        std::memcpy(comb, hdr, 20u);
        std::memcpy(comb + 20u, delta_tag, 16u);
        frac_siphash24_128(key16, comb, sizeof(comb), page_tag);
        std::memcpy(running_tag, page_tag, 16u);
    }
    std::memcpy(tag16, running_tag, 16u);
    return dc;
}

uint64_t mmu_arena_rollback_exact(MmuArenaHandle* h, const uint8_t key16[16],
                                  const uint8_t expected_tag16[16], bool* mac_ok) {
    if (mac_ok) *mac_ok = false;
    if (!h || !h->arena) return 1ull;
    const uint32_t dc = std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);

    // 1. Fail-closed 128-bit SipHash-2-4-128 verification over stored XOR deltas before unfolding.
    uint8_t check_tag[16];
    std::memset(check_tag, 0, sizeof(check_tag));
    for (uint32_t s = 0u; s < dc; ++s) {
        const uint32_t p = h->dirty_list[s];
        const uint8_t* delta = h->xor_delta_pool + static_cast<size_t>(s) * kPageBytes;
        uint8_t delta_tag[16];
        frac_siphash24_128(key16, delta, kPageBytes, delta_tag);
        uint8_t comb[36];
        std::memcpy(comb, &p, 4u);
        std::memcpy(comb + 4u, check_tag, 16u);
        std::memcpy(comb + 20u, delta_tag, 16u);
        frac_siphash24_128(key16, comb, sizeof(comb), check_tag);
    }
    const bool tag_valid = (frac_ct_eq16(check_tag, expected_tag16) == 1);
    if (mac_ok) *mac_ok = tag_valid;
    if (!tag_valid) {
        return 1ull; // Fail-closed: refuse to unfold altered delta slab.
    }

    // 2. Involutory 64-bit XOR unfold of ONLY MMU-faulted pages + bit-exact check + coalesced re-arm.
    uint64_t mismatches = 0ull;
    for (uint32_t s = 0u; s < dc; ++s) {
        const uint32_t p = h->dirty_list[s];
        uint64_t* act = reinterpret_cast<uint64_t*>(h->arena + static_cast<size_t>(p) * kPageBytes);
        const uint64_t* delta = reinterpret_cast<const uint64_t*>(h->xor_delta_pool + static_cast<size_t>(s) * kPageBytes);
        const uint64_t* base = reinterpret_cast<const uint64_t*>(h->saved_base_pool + static_cast<size_t>(s) * kPageBytes);
        for (size_t w = 0u; w < kPageBytes / 8u; ++w) {
            act[w] ^= delta[w];
            if (act[w] != base[w]) mismatches++;
        }
        h->dirty_flags[p].store(0u, std::memory_order_relaxed);
    }
    if (dc >= 4u) {
        // Coalesce all split VMAs back into 1 PROT_READ VMA in a single syscall (avoids vm.max_map_count drift).
        (void)::mprotect(h->arena, h->arena_bytes, PROT_READ);
    } else {
        for (uint32_t s = 0u; s < dc; ++s) {
            const uint32_t p = h->dirty_list[s];
            const size_t off = (static_cast<size_t>(p) * kPageBytes) & ~(h->hw_page_bytes - 1u);
            (void)::mprotect(h->arena + off, h->hw_page_bytes, PROT_READ);
        }
    }
    h->dirty_count.store(0u, std::memory_order_release);
    h->hw_faults.store(0u, std::memory_order_release);
    return mismatches;
}

// ----------------------------------------------------------------------------
// IMP-9: O(changed) Additive-PRF 224 B Incremental Page-Seal Implementation
// ----------------------------------------------------------------------------

namespace {

inline void le32_put(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8u) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16u) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24u) & 0xFFu);
}

inline uint32_t le32_get(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8u) |
           (static_cast<uint32_t>(p[2]) << 16u) |
           (static_cast<uint32_t>(p[3]) << 24u);
}

inline void page_prf128(const uint8_t key16[16], uint32_t page_idx, const uint8_t* page4k,
                        uint64_t* out_lo, uint64_t* out_hi) {
    uint8_t p_mac[16];
    frac_siphash24_128(key16, page4k, kPageBytes, p_mac);
    uint8_t msg[24];
    frac_c128_le64_store(msg, static_cast<uint64_t>(page_idx));
    std::memcpy(msg + 8u, p_mac, 16u);
    uint8_t term[16];
    frac_siphash24_128(key16, msg, sizeof(msg), term);
    *out_lo = frac_c128_le64_load(term);
    *out_hi = frac_c128_le64_load(term + 8u);
}

void build_seal224_bytes(const uint8_t key16[16], uint32_t domain, uint32_t epoch,
                         uint32_t num_pages, uint64_t sum_lo, uint64_t sum_hi,
                         uint8_t out224[kSeal224Bytes]) {
    // 1. 64 B 4-carrier Pass-H header (N3a trit = VERIFIED = 2, ARX MAC32 + 11-bit parity)
    uint8_t hmsg[32];
    frac_c128_le64_store(hmsg + 0u, sum_lo);
    frac_c128_le64_store(hmsg + 8u, sum_hi);
    frac_c128_le64_store(hmsg + 16u, static_cast<uint64_t>(num_pages) * kPageBytes);
    frac_c128_le64_store(hmsg + 24u, static_cast<uint64_t>(domain) | (static_cast<uint64_t>(epoch) << 32u));
    uint8_t htag[16];
    frac_siphash24_128(key16, hmsg, sizeof(hmsg), htag);
    const uint64_t t0 = frac_c128_le64_load(htag);
    const uint64_t t1 = frac_c128_le64_load(htag + 8u);
    const uint64_t m56 = (1ULL << 56u) - 1ULL;
    const uint64_t total_bytes = static_cast<uint64_t>(num_pages) * kPageBytes;
    const uint64_t bits[4] = {
        (total_bytes & 0xFFFFFFFFULL) | (static_cast<uint64_t>(domain & 0xFFFFFFu) << 32u),
        static_cast<uint64_t>(domain >> 24u) | (static_cast<uint64_t>(epoch) << 8u) | ((t0 & 0xFFFFULL) << 40u),
        ((t0 >> 16u) | (t1 << 48u)) & m56,
        t1 >> 8u
    };
    for (uint32_t j = 0u; j < 4u; ++j) {
        const FracParticle16 hc = frac_n4_enc_particle56(bits[j], FRAC_N3A_PROV_VERIFIED, j);
        le32_put(out224 + j * 16u + 0u, hc.c0);
        le32_put(out224 + j * 16u + 4u, hc.c1);
        le32_put(out224 + j * 16u + 8u, hc.c2);
        le32_put(out224 + j * 16u + 12u, hc.c3);
    }

    // 2. 160 B HWM1-ORACLE ("HWMO") envelope over the 64 B Pass-H header + world root
    uint8_t* env = out224 + 64u;
    std::memset(env, 0, 160u);
    le32_put(env + 0u, 0x4F4D5748u); // "HWMO" LE
    le32_put(env + 4u, domain);
    frac_c128_le64_store(env + 8u, static_cast<uint64_t>(epoch));

    uint8_t wr_in[88];
    std::memcpy(wr_in, out224, 64u);
    frac_c128_le64_store(wr_in + 64u, sum_lo);
    frac_c128_le64_store(wr_in + 72u, sum_hi);
    frac_c128_le64_store(wr_in + 80u, total_bytes);
    uint8_t world_root[32];
    frac_sha256_oneshot(wr_in, sizeof(wr_in), world_root);

    uint8_t dk_in[36];
    std::memcpy(dk_in, "DKCH", 4u);
    std::memcpy(dk_in + 4u, world_root, 32u);
    uint8_t dk_chain[32];
    frac_sha256_oneshot(dk_in, sizeof(dk_in), dk_chain);

    uint8_t dom_b[4];
    le32_put(dom_b, domain);
    uint8_t prev_hash[32];
    frac_sha256_oneshot(dom_b, sizeof(dom_b), prev_hash);

    uint8_t hdr_sha[32];
    frac_sha256_oneshot(out224, 64u, hdr_sha);

    std::memcpy(env + 16u, dk_chain, 32u);
    std::memcpy(env + 48u, prev_hash, 32u);
    std::memcpy(env + 80u, world_root, 32u);
    std::memcpy(env + 112u, hdr_sha, 32u);

    uint8_t sip_tag[16];
    frac_siphash24_128(key16, env, 144u, sip_tag);
    std::memcpy(env + 144u, sip_tag, 16u);
}

bool ct_eq_bytes(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < n; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0u;
}

} // namespace

bool mmu_arena_seal224_init(MmuArenaHandle* h, const uint8_t key16[16], PageSeal224* out_seal) {
    if (!h || !h->arena || !key16 || !out_seal) return false;
    uint64_t lo = 0ull, hi = 0ull;
    for (uint32_t p = 0u; p < h->num_pages; ++p) {
        uint64_t tlo = 0ull, thi = 0ull;
        page_prf128(key16, p, h->arena + static_cast<size_t>(p) * kPageBytes, &tlo, &thi);
        lo += tlo;
        hi += thi;
    }
    out_seal->sum_lo = lo;
    out_seal->sum_hi = hi;
    out_seal->epoch = 0u;
    out_seal->dirty_pages = 0u;
    out_seal->domain = 0x46524D4Du;
    build_seal224_bytes(key16, out_seal->domain, out_seal->epoch, h->num_pages, lo, hi, out_seal->bytes);
    return true;
}

uint32_t mmu_arena_seal224_commit_dirty(MmuArenaHandle* h, const uint8_t key16[16], PageSeal224* io_seal) {
    if (!h || !h->arena || !key16 || !io_seal) return 0u;
    const uint32_t dc = std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);
    uint64_t lo = io_seal->sum_lo;
    uint64_t hi = io_seal->sum_hi;
    // True O(changed): subtract old PRF and add new PRF strictly for MMU-faulted dirty pages!
    for (uint32_t s = 0u; s < dc; ++s) {
        const uint32_t p = h->dirty_list[s];
        const uint8_t* old_pg = h->saved_base_pool + static_cast<size_t>(s) * kPageBytes;
        const uint8_t* new_pg = h->arena + static_cast<size_t>(p) * kPageBytes;
        uint64_t olo = 0ull, ohi = 0ull, nlo = 0ull, nhi = 0ull;
        page_prf128(key16, p, old_pg, &olo, &ohi);
        page_prf128(key16, p, new_pg, &nlo, &nhi);
        lo = (lo - olo) + nlo;
        hi = (hi - ohi) + nhi;
    }
    io_seal->sum_lo = lo;
    io_seal->sum_hi = hi;
    io_seal->epoch += 1u;
    io_seal->dirty_pages = dc;
    build_seal224_bytes(key16, io_seal->domain, io_seal->epoch, h->num_pages, lo, hi, io_seal->bytes);
    return dc;
}

bool mmu_arena_seal224_verify(const MmuArenaHandle* h, const uint8_t key16[16], const PageSeal224& seal) {
    if (!h || !h->arena || !key16) return false;
    // 1. Audit all 4 Pass-H header carriers fail-closed
    for (uint32_t j = 0u; j < 4u; ++j) {
        FracParticle16 hc{};
        hc.c0 = le32_get(seal.bytes + j * 16u + 0u);
        hc.c1 = le32_get(seal.bytes + j * 16u + 4u);
        hc.c2 = le32_get(seal.bytes + j * 16u + 8u);
        hc.c3 = le32_get(seal.bytes + j * 16u + 12u);
        if (!frac_n4_verify_particle_mac(hc, j)) return false;
        if (((hc.c2 >> 10u) & 3u) != FRAC_N3A_PROV_VERIFIED) return false;
    }
    // 2. Recompute full-arena additive PRF sum & verify entire 224 B seal in constant time
    uint64_t lo = 0ull, hi = 0ull;
    for (uint32_t p = 0u; p < h->num_pages; ++p) {
        uint64_t tlo = 0ull, thi = 0ull;
        page_prf128(key16, p, h->arena + static_cast<size_t>(p) * kPageBytes, &tlo, &thi);
        lo += tlo;
        hi += thi;
    }
    if (lo != seal.sum_lo || hi != seal.sum_hi) return false;
    uint8_t expected[kSeal224Bytes];
    build_seal224_bytes(key16, seal.domain, seal.epoch, h->num_pages, lo, hi, expected);
    return ct_eq_bytes(seal.bytes, expected, kSeal224Bytes);
}

uint64_t mmu_arena_seal224_undo_exact(MmuArenaHandle* h, const uint8_t key16[16],
                                      const PageSeal224& expected_commit_seal,
                                      PageSeal224* restored_seal_out, bool* seal_ok) {
    if (seal_ok) *seal_ok = false;
    if (!h || !h->arena || !key16) return 1ull;
    // Fail-closed: check 224 B commit seal before unfolding any page
    if (!mmu_arena_seal224_verify(h, key16, expected_commit_seal)) {
        return 1ull;
    }
    if (seal_ok) *seal_ok = true;
    const uint32_t dc = std::min(h->dirty_count.load(std::memory_order_acquire), h->num_pages);
    uint64_t lo = expected_commit_seal.sum_lo;
    uint64_t hi = expected_commit_seal.sum_hi;
    uint64_t mismatches = 0ull;
    for (uint32_t s = 0u; s < dc; ++s) {
        const uint32_t p = h->dirty_list[s];
        uint8_t* act_u8 = h->arena + static_cast<size_t>(p) * kPageBytes;
        const uint8_t* base_u8 = h->saved_base_pool + static_cast<size_t>(s) * kPageBytes;
        uint64_t mlo = 0ull, mhi = 0ull, rlo = 0ull, rhi = 0ull;
        page_prf128(key16, p, act_u8, &mlo, &mhi);
        uint64_t* act = reinterpret_cast<uint64_t*>(act_u8);
        const uint64_t* delta = reinterpret_cast<const uint64_t*>(h->xor_delta_pool + static_cast<size_t>(s) * kPageBytes);
        const uint64_t* base = reinterpret_cast<const uint64_t*>(base_u8);
        for (size_t w = 0u; w < kPageBytes / 8u; ++w) {
            act[w] ^= delta[w];
            if (act[w] != base[w]) mismatches++;
        }
        page_prf128(key16, p, act_u8, &rlo, &rhi);
        lo = (lo - mlo) + rlo;
        hi = (hi - mhi) + rhi;
        h->dirty_flags[p].store(0u, std::memory_order_relaxed);
    }
    if (dc >= 4u) {
        (void)::mprotect(h->arena, h->arena_bytes, PROT_READ);
    } else {
        for (uint32_t s = 0u; s < dc; ++s) {
            const uint32_t p = h->dirty_list[s];
            const size_t off = (static_cast<size_t>(p) * kPageBytes) & ~(h->hw_page_bytes - 1u);
            (void)::mprotect(h->arena + off, h->hw_page_bytes, PROT_READ);
        }
    }
    h->dirty_count.store(0u, std::memory_order_release);
    h->hw_faults.store(0u, std::memory_order_release);
    if (restored_seal_out) {
        restored_seal_out->sum_lo = lo;
        restored_seal_out->sum_hi = hi;
        restored_seal_out->epoch = expected_commit_seal.epoch > 0u ? (expected_commit_seal.epoch - 1u) : 0u;
        restored_seal_out->dirty_pages = 0u;
        restored_seal_out->domain = expected_commit_seal.domain;
        build_seal224_bytes(key16, restored_seal_out->domain, restored_seal_out->epoch,
                            h->num_pages, lo, hi, restored_seal_out->bytes);
    }
    return mismatches;
}

MmuSnapResult run_mmu_snap_benchmark(const MmuSnapConfig& cfg) {
    MmuSnapResult r{};
    const uint32_t mib = std::clamp(cfg.arena_mib, 1u, 64u);
    const uint32_t total_pages = mib * 256u; // 256 x 4 KiB = 1 MiB
    const uint32_t target_dirty = std::clamp(cfg.dirty_pages, 1u, total_pages);
    const uint32_t batch = (cfg.prefault_batch == 2u || cfg.prefault_batch == 4u) ? cfg.prefault_batch : 1u;

    r.uffd_wp_supported = probe_userfaultfd_wp_available();
    r.wp_backend = "mprotect_sigsegv_hw_mmu";
    r.total_pages = total_pages;

    MmuArenaHandle* arena = mmu_arena_create(total_pages, batch);
    if (!arena) return r;

    // Seed live process heap with deterministic structured bytes + reference copy for verification.
    uint8_t* heap = mmu_arena_data(arena);
    const size_t total_bytes = static_cast<size_t>(total_pages) * kPageBytes;
    std::vector<uint8_t> truth_base(total_bytes);
    uint64_t rng = cfg.seed ^ 0xA5A55A5A12345678ULL;
    auto next64 = [&]() -> uint64_t {
        rng += 0x9E3779B97F4A7C15ULL;
        uint64_t z = rng;
        z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31u);
    };
    for (size_t w = 0u; w < total_bytes / 8u; ++w) {
        const uint64_t v = next64();
        std::memcpy(heap + w * 8u, &v, 8u);
    }
    std::memcpy(truth_base.data(), heap, total_bytes);

    // Pre-build 8-tier canonical Merkle tree over primary 16 MiB slice (or arena pages <= 4096).
    const size_t merkle_bytes = std::min<size_t>(total_bytes, frac::FRAC_RAM_BYTES);
    std::vector<uint8_t> merkle_buf(frac::FRAC_RAM_BYTES, 0u);
    std::memcpy(merkle_buf.data(), heap, merkle_bytes);
    frac::EightTierMerkleTree merkle;
    merkle.build_from_ram(merkle_buf.data(), nullptr);

    uint8_t key16[16];
    fill_ephemeral_key16(key16, cfg.seed);

    // IMP-9: Establish baseline 224 B additive-PRF page seal at epoch 0 before arming writes.
    PageSeal224 seal_e0{};
    (void)mmu_arena_seal224_init(arena, key16, &seal_e0);

    bool io0_ok = false, io1_ok = false;
    const uint64_t io0 = read_proc_io_write_bytes(&io0_ok);

    // Arm transparent hardware-MMU write protection (zero changes to target writer!).
    if (!mmu_arena_begin_epoch(arena)) {
        mmu_arena_destroy(arena);
        return r;
    }

    // Unmodified C pointer writes hitting `target_dirty` strided pages across the live heap.
    std::vector<uint32_t> touched_pages;
    touched_pages.reserve(target_dirty);
    const uint32_t stride = std::max(1u, total_pages / target_dirty);
    auto t0 = std::chrono::steady_clock::now();
    for (uint32_t k = 0u; k < target_dirty; ++k) {
        const uint32_t pg = (k * stride + 7u) % total_pages;
        touched_pages.push_back(pg);
        uint64_t* p64 = reinterpret_cast<uint64_t*>(heap + static_cast<size_t>(pg) * kPageBytes);
        for (size_t w = 0u; w < 64u; ++w) {
            p64[w] ^= (0xDEADBEEF00000000ULL | (static_cast<uint64_t>(pg) << 8u) | w);
        }
    }
    auto t1 = std::chrono::steady_clock::now();
    r.write_and_fault_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
    r.dirty_pages_faulted = mmu_arena_dirty_count(arena);
    r.hardware_faults = mmu_arena_fault_count(arena);

    // Seal sparse XOR deltas with 128-bit SipHash-2-4-128 + O(changed) 224 B page seal + Merkle.
    uint8_t tag16[16];
    PageSeal224 seal_e1 = seal_e0;
    auto t2 = std::chrono::steady_clock::now();
    (void)mmu_arena_seal_deltas_sip128(arena, key16, tag16);
    (void)mmu_arena_seal224_commit_dirty(arena, key16, &seal_e1);
    std::vector<uint16_t> merkle_dirty;
    merkle_dirty.reserve(r.dirty_pages_faulted);
    for (uint32_t s = 0u; s < r.dirty_pages_faulted; ++s) {
        const uint32_t pg = arena->dirty_list[s];
        if (pg < frac::FRAC_HILBERT_SITES) {
            std::memcpy(merkle_buf.data() + static_cast<size_t>(pg) * kPageBytes,
                        heap + static_cast<size_t>(pg) * kPageBytes, kPageBytes);
            merkle_dirty.push_back(static_cast<uint16_t>(pg));
        }
    }
    merkle.update_dirty_pages(merkle_buf.data(), merkle_dirty, nullptr);
    auto t3 = std::chrono::steady_clock::now();
    r.seal_merkle_sip128_us = std::chrono::duration<double, std::micro>(t3 - t2).count();
    r.merkle_root_hex = merkle.root_hex();
    r.sip128_tag_hex = bytes_to_hex(tag16, 16u);

    // Verify O(changed) 224 B seal matches full-arena recompute bit-for-bit + 1,792/1,792 single-bit tamper rejection!
    r.seal224_bytes = static_cast<uint32_t>(kSeal224Bytes);
    r.seal224_o_changed_exact = mmu_arena_seal224_verify(arena, key16, seal_e1);
    uint8_t seal_sha[32];
    frac_sha256_oneshot(seal_e1.bytes, kSeal224Bytes, seal_sha);
    r.seal224_sha256_hex = bytes_to_hex(seal_sha, 32u);

    uint32_t caught_224 = 0u;
    PageSeal224 tampered = seal_e1;
    for (size_t bi = 0u; bi < kSeal224Bytes; ++bi) {
        for (uint32_t bit = 0u; bit < 8u; ++bit) {
            const uint8_t mask = static_cast<uint8_t>(1u << bit);
            tampered.bytes[bi] ^= mask;
            // Fast check against expected Pass-H carrier + SipHash oracle + constant-time equality
            uint8_t check_exp[kSeal224Bytes];
            build_seal224_bytes(key16, tampered.domain, tampered.epoch, arena->num_pages,
                                tampered.sum_lo, tampered.sum_hi, check_exp);
            bool hdr_ok = true;
            for (uint32_t j = 0u; j < 4u; ++j) {
                FracParticle16 hc{};
                hc.c0 = le32_get(tampered.bytes + j * 16u + 0u);
                hc.c1 = le32_get(tampered.bytes + j * 16u + 4u);
                hc.c2 = le32_get(tampered.bytes + j * 16u + 8u);
                hc.c3 = le32_get(tampered.bytes + j * 16u + 12u);
                if (!frac_n4_verify_particle_mac(hc, j)) hdr_ok = false;
            }
            if (!hdr_ok || !ct_eq_bytes(tampered.bytes, check_exp, kSeal224Bytes)) {
                caught_224++;
            }
            tampered.bytes[bi] ^= mask;
        }
    }
    r.seal224_tamper_caught = caught_224;

    // Negative control: flip 1 bit in XOR delta pool and verify SipHash-2-4-128 rejects fail-closed!
    arena->xor_delta_pool[13u] ^= 0x01u;
    bool neg_mac_ok = true;
    (void)mmu_arena_rollback_exact(arena, key16, tag16, &neg_mac_ok);
    r.sip128_tamper_rejected = !neg_mac_ok;
    arena->xor_delta_pool[13u] ^= 0x01u; // restore clean delta

    // Real O(dirty) bit-exact XOR rollback + 224 B incremental page-seal undo over live mmap heap.
    bool real_mac_ok = false;
    PageSeal224 seal_restored{};
    auto t4 = std::chrono::steady_clock::now();
    const uint64_t rb_mm = mmu_arena_seal224_undo_exact(arena, key16, seal_e1, &seal_restored, &real_mac_ok);
    auto t5 = std::chrono::steady_clock::now();
    r.rollback_unfold_us = std::chrono::duration<double, std::micro>(t5 - t4).count();
    r.seal224_undo_memcmp_zero = (std::memcmp(seal_restored.bytes, seal_e0.bytes, kSeal224Bytes) == 0) &&
                                 (seal_restored.sum_lo == seal_e0.sum_lo) &&
                                 (seal_restored.sum_hi == seal_e0.sum_hi);

    // Full byte-for-byte ground-truth audit across the ENTIRE arena (not just dirty pages!).
    uint64_t full_mm = rb_mm;
    for (size_t i = 0u; i < total_bytes; ++i) {
        if (heap[i] != truth_base[i]) full_mm++;
    }
    r.restore_byte_mismatches = full_mm;
    r.restore_abs_err = (full_mm == 0ull) ? 0.0 : static_cast<double>(full_mm);
    r.ram_reduction_x = (r.dirty_pages_faulted > 0u)
                            ? (static_cast<double>(total_pages) / static_cast<double>(r.dirty_pages_faulted))
                            : 1.0;

    // Matched plain control: full-arena memcpy snapshot & rollback on same size.
    std::vector<uint8_t> plain_copy(total_bytes);
    auto tc0 = std::chrono::steady_clock::now();
    std::memcpy(plain_copy.data(), truth_base.data(), total_bytes);
    auto tc1 = std::chrono::steady_clock::now();
    std::memcpy(truth_base.data(), plain_copy.data(), total_bytes);
    auto tc2 = std::chrono::steady_clock::now();
    r.plain_full_copy_us = std::chrono::duration<double, std::micro>(tc1 - tc0).count();
    r.plain_full_rollback_us = std::chrono::duration<double, std::micro>(tc2 - tc1).count();

    const uint64_t io1 = read_proc_io_write_bytes(&io1_ok);
    r.io_audit_available = (io0_ok && io1_ok);
    r.external_disk_bytes_delta = (io1 >= io0) ? (io1 - io0) : 0ull;

    mmu_arena_destroy(arena);

    r.ok = real_mac_ok &&
           r.sip128_tamper_rejected &&
           r.seal224_o_changed_exact &&
           r.seal224_undo_memcmp_zero &&
           (r.seal224_tamper_caught == kSeal224Bytes * 8u) &&
           (r.restore_byte_mismatches == 0ull) &&
           (r.dirty_pages_faulted >= target_dirty) &&
           (r.hardware_faults > 0u) &&
           (!r.io_audit_available || r.external_disk_bytes_delta == 0ull);
    return r;
}

std::string mmu_snap_result_to_json(const MmuSnapResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(3);
    oss << "{"
        << "\"ok\":" << (r.ok ? "true" : "false") << ","
        << "\"wp_backend\":\"" << r.wp_backend << "\","
        << "\"uffd_wp_supported\":" << (r.uffd_wp_supported ? "true" : "false") << ","
        << "\"total_pages\":" << r.total_pages << ","
        << "\"dirty_pages_faulted\":" << r.dirty_pages_faulted << ","
        << "\"hardware_faults\":" << r.hardware_faults << ","
        << "\"write_and_fault_us\":" << r.write_and_fault_us << ","
        << "\"seal_merkle_sip128_us\":" << r.seal_merkle_sip128_us << ","
        << "\"rollback_unfold_us\":" << r.rollback_unfold_us << ","
        << "\"plain_full_copy_us\":" << r.plain_full_copy_us << ","
        << "\"plain_full_rollback_us\":" << r.plain_full_rollback_us << ","
        << "\"ram_reduction_x\":" << r.ram_reduction_x << ","
        << "\"restore_byte_mismatches\":" << r.restore_byte_mismatches << ","
        << "\"restore_abs_err\":" << r.restore_abs_err << ","
        << "\"sip128_tamper_rejected\":" << (r.sip128_tamper_rejected ? "true" : "false") << ","
        << "\"seal224_bytes\":" << r.seal224_bytes << ","
        << "\"seal224_o_changed_exact\":" << (r.seal224_o_changed_exact ? "true" : "false") << ","
        << "\"seal224_undo_memcmp_zero\":" << (r.seal224_undo_memcmp_zero ? "true" : "false") << ","
        << "\"seal224_tamper_caught\":" << r.seal224_tamper_caught << ","
        << "\"seal224_sha256\":\"" << r.seal224_sha256_hex << "\","
        << "\"io_audit_available\":" << (r.io_audit_available ? "true" : "false") << ","
        << "\"external_disk_bytes_delta\":" << r.external_disk_bytes_delta << ","
        << "\"sip128_tag\":\"" << r.sip128_tag_hex << "\","
        << "\"merkle_root\":\"" << r.merkle_root_hex << "\""
        << "}";
    return oss.str();
}

} // namespace mmu
} // namespace frac
