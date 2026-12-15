#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace frac {
namespace mmu {

static constexpr size_t kSeal224Bytes = 224u; // 64 B Pass-H 4-carrier header + 160 B HWM1-ORACLE

struct PageSeal224 {
    uint8_t  bytes[kSeal224Bytes]{};
    uint64_t sum_lo = 0ull;
    uint64_t sum_hi = 0ull;
    uint32_t epoch = 0u;
    uint32_t dirty_pages = 0u;
    uint32_t domain = 0x46524D4Du; // 'FRMM'
};

struct MmuSnapConfig {
    uint32_t arena_mib = 16u;          // Live mmap process arena size (default 16 MiB = 4,096 pages)
    uint32_t dirty_pages = 32u;        // Unmodified pointer writes touching this many 4 KiB pages
    uint32_t prefault_batch = 1u;      // Pages unlocked per fault (1, 2, or 4)
    uint64_t seed = 2026ull;
};

struct MmuSnapResult {
    bool ok = false;
    bool uffd_wp_supported = false;
    std::string wp_backend;            // "mprotect_sigsegv_hw_mmu" (with uffd WP probe status)
    uint32_t total_pages = 0u;
    uint32_t dirty_pages_faulted = 0u;
    uint32_t hardware_faults = 0u;
    double write_and_fault_us = 0.0;
    double seal_merkle_sip128_us = 0.0;
    double rollback_unfold_us = 0.0;
    double plain_full_copy_us = 0.0;
    double plain_full_rollback_us = 0.0;
    double ram_reduction_x = 1.0;
    uint64_t restore_byte_mismatches = 0ull;
    double restore_abs_err = 0.0;
    bool sip128_tamper_rejected = false;
    bool io_audit_available = false;
    uint64_t external_disk_bytes_delta = 0ull;
    std::string merkle_root_hex;
    std::string sip128_tag_hex;
    uint32_t seal224_bytes = static_cast<uint32_t>(kSeal224Bytes);
    bool seal224_o_changed_exact = false;
    bool seal224_undo_memcmp_zero = false;
    uint32_t seal224_tamper_caught = 0u;
    std::string seal224_sha256_hex;
};

// Probes whether the host kernel allows unprivileged userfaultfd write-protect.
bool probe_userfaultfd_wp_available();

// Runs a real hardware-MMU transparent process snapshot + rollback benchmark
// on an unmodified mmap heap with 128-bit SipHash-2-4-128 + incremental Merkle.
MmuSnapResult run_mmu_snap_benchmark(const MmuSnapConfig& cfg);

// Lightweight transparent MMU epoch helper for swarm W2 evaluation (zero disk I/O).
struct MmuArenaHandle;
MmuArenaHandle* mmu_arena_create(uint32_t num_pages, uint32_t prefault_batch);
void mmu_arena_destroy(MmuArenaHandle* h);
uint8_t* mmu_arena_data(MmuArenaHandle* h);
uint32_t mmu_arena_num_pages(const MmuArenaHandle* h);
bool mmu_arena_begin_epoch(MmuArenaHandle* h);
uint32_t mmu_arena_dirty_count(const MmuArenaHandle* h);
uint32_t mmu_arena_fault_count(const MmuArenaHandle* h);
// Seals dirty XOR deltas with SipHash-2-4-128 into tag16, returns dirty pages sealed.
uint32_t mmu_arena_seal_deltas_sip128(MmuArenaHandle* h, const uint8_t key16[16], uint8_t tag16[16]);
// Bit-exact XOR rollback of ONLY MMU-faulted pages; returns mismatch count (must be 0).
uint64_t mmu_arena_rollback_exact(MmuArenaHandle* h, const uint8_t key16[16], const uint8_t expected_tag16[16], bool* mac_ok);

// IMP-9: O(changed) additive-PRF 224 B incremental page-seal primitives (64 B Pass-H header + 160 B HWM1-ORACLE).
bool mmu_arena_seal224_init(MmuArenaHandle* h, const uint8_t key16[16], PageSeal224* out_seal);
uint32_t mmu_arena_seal224_commit_dirty(MmuArenaHandle* h, const uint8_t key16[16], PageSeal224* io_seal);
bool mmu_arena_seal224_verify(const MmuArenaHandle* h, const uint8_t key16[16], const PageSeal224& seal);
uint64_t mmu_arena_seal224_undo_exact(MmuArenaHandle* h, const uint8_t key16[16],
                                      const PageSeal224& expected_commit_seal,
                                      PageSeal224* restored_seal_out, bool* seal_ok);

std::string mmu_snap_result_to_json(const MmuSnapResult& r);

} // namespace mmu
} // namespace frac
