#ifndef FRAC_SOFTSPACE2_H
#define FRAC_SOFTSPACE2_H

// ============================================================================
// frac_softspace2.h — True Softspace^2 Engine for `frac` v2.0
//
// Provides:
//   1. Asymmetric In-RAM Softspace^2 Pre-Compressor (`frac pack`, W4 engine):
//      Races `raw | RLE | Delta+RLE | LZ-hash` per 4/8/16 KiB chunk inside
//      isolated N5 RAM buffers, verifies SHA-256 exactness in RAM, and emits
//      raw compact bytes (never 2.31x Pass-H particles on disk).
//   2. Kernel-vs-Userspace Canonical 8-Tier Merkle Parity Verification:
//      Directly compares Linux `/dev/softspace0` kernel loop structure over
//      `frac_merkle_canonical.h` against `EightTierMerkleTree::build_from_ram`
//      and `EightTierMerkleTree::update_dirty_pages` across all 4,096 pages.
//   3. Full Two-Speed Pure-Softspace IPR Hybrid Swarm (`frac swarm`):
//      1,000 Tier-3 N2 scout IPR rounds -> 50 Tier-2 N5 refinement rounds ->
//      matched 1,050-round plain/legacy-frac control -> deduplicated zero-leak
//      SPLIT_TEST (8 unseen scenes) across W1..W6 with 0 B `/proc/self/io`
//      audited pure-RAM execution, ephemeral `getrandom(2)` COSE_Sign1 key,
//      0 MAC errors, 100% adversarial tamper catch, and bit-exact XOR unfold.
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace frac {
namespace ss2 {

// ----------------------------------------------------------------------------
// 1. Asymmetric Softspace^2 In-RAM Pre-Compressor (`frac pack`)
// ----------------------------------------------------------------------------

struct PackConfig {
    std::string input_path;          // Empty => RAM-only benchmark mode (0 B disk writes)
    std::string output_path;         // Output path for file-to-file pack/unpack
    bool        unpack = false;      // false = pack, true = unpack
    uint32_t    chunk_kb = 8u;       // 4, 8, or 16 KiB (default 8 KiB)
    uint32_t    strategy_mask = 0x1Fu;// bit0=raw, bit1=RLE, bit2=Delta+RLE, bit3=LZ8, bit4=LZ12 (4 KiB window)
    uint64_t    bench_seed = 2026ull;// Deterministic seed for RAM-only benchmark mode
    uint32_t    bench_chunks = 8u;   // Chunks generated in RAM-only benchmark mode
    bool        quiet = false;
};

struct PackResult {
    bool        ok = false;
    bool        unpack_mode = false;
    bool        ram_only_bench = false;
    bool        sha256_exact = false;
    uint64_t    raw_bytes = 0;
    uint64_t    packed_bytes = 0;
    double      compression_ratio = 1.0;
    double      encode_ms = 0.0;
    double      decode_ms = 0.0;
    double      decode_mbs = 0.0;
    uint32_t    chunks_processed = 0;
    uint32_t    mode_counts[5]{0u, 0u, 0u, 0u, 0u}; // raw, rle, delta_rle, lz8, lz12
    bool        io_audit_available = false;
    uint64_t    external_disk_bytes_delta = 0;
    std::string raw_sha256;
    std::string packed_sha256;
    std::string detail;
};

// In-RAM buffer pack/unpack helpers (compact raw bitstream with "FRACPK01" header)
bool softspace_pack_buffer(
    const uint8_t* raw_data,
    size_t raw_len,
    uint32_t chunk_kb,
    uint32_t strategy_mask,
    std::vector<uint8_t>& packed_out,
    uint32_t mode_counts_out[5] = nullptr,
    double* encode_ms_out = nullptr
);

bool softspace_unpack_buffer(
    const uint8_t* packed_data,
    size_t packed_len,
    std::vector<uint8_t>& raw_out,
    double* decode_ms_out = nullptr,
    bool* sha256_verified_out = nullptr
);

// High-level `frac pack` entry point (supports file-to-file & 0 B RAM-only benchmark)
PackResult run_softspace_pack(const PackConfig& cfg);

// ----------------------------------------------------------------------------
// 2. Kernel-vs-Userspace Canonical 8-Tier Merkle Parity Test
// ----------------------------------------------------------------------------

struct MerkleParityReport {
    bool        ok = false;
    bool        full_build_parity = false;
    bool        incremental_parity = false;
    bool        tamper_detected = false;
    uint32_t    mismatches = 0;
    uint32_t    dirty_pages_tested = 0;
    double      full_build_ms = 0.0;
    double      incremental_ms = 0.0;
    double      speedup_x = 1.0;
    std::string kernel_root_hex;
    std::string userspace_root_hex;
    std::string kernel_inc_root_hex;
    std::string userspace_inc_root_hex;
};

bool verify_kernel_userspace_merkle_parity(MerkleParityReport* report_out = nullptr);

// ----------------------------------------------------------------------------
// 3. Full Two-Speed Pure-Softspace IPR Hybrid Swarm (`frac swarm`)
// ----------------------------------------------------------------------------

struct SwarmConfig {
    int         scouts = 1000;
    int         refine = 50;
    uint64_t    seed = 2026ull;
    std::string save_policy_path;  // e.g. "frac/build/frac_os_policy.n4ss"
    std::string report_json_path;  // e.g. "receipts/FRAC-SWARM-LEDGER.json"
    bool        quiet = false;
};

struct OsPolicyParams {
    int   comp_tile_px = 16;
    float comp_dirty_thresh = 0.011f;
    float comp_scout_motion = 0.4775f;
    int   snap_block_group = 1;
    float snap_change_eps = 0.0016f;
    float ai_skill_keep = 0.291f;
    float ai_scout_thresh = 0.775f;
    int   ai_ss2_branches = 7;
    int         cmp_strategy_mask = 31;
    int         cmp_chunk_kb = 8;
    int         ipc_batch_blocks = 9;
    int         ipc_auth_mode = 1;      // 0 = N4 Particle MAC32, 1 = Direct 128-bit SipHash-2-4-128 Boundary + XOR Quarantine
    int         mmu_prefault_batch = 1; // 1, 2, or 4 pages unlocked per hardware-MMU write fault
    int         kv_branches = 5;
    int         merkle_incremental = 1;
    int         use_softspace = 1;
};

struct WorkloadSuiteMetrics {
    // W1: Tiled Video & Desktop Compositor
    double   w1_fps = 0.0;
    double   w1_psnr_db = 0.0;
    double   w1_bw_ratio = 1.0;
    // W2: Workspace Snapshot & Rollback
    double   w2_snap_us = 0.0;
    double   w2_rollback_us = 0.0;
    double   w2_mem_ratio = 1.0;
    bool     w2_bit_exact = false;
    // W3: Multi-Skill AI Desktop Assistant + Real Softspace^2 Verifier
    double   w3_switch_us = 0.0;
    double   w3_ram_ratio = 1.0;
    double   w3_snr_db = 0.0;
    double   w3_ss2_acc = 0.0;
    // W4: Asymmetric Softspace^2 In-RAM Smart Pre-Compressor
    double   w4_comp_ratio = 1.0;
    double   w4_decode_mbs = 0.0;
    bool     w4_sha_exact = false;
    // W5: Zero-Trust Container IPC & Untrusted Plugin Sandbox
    double   w5_ipc_mbs = 0.0;
    double   w5_tamper_catch = 0.0;
    bool     w5_root_clean = false;
    // W6: Skilling 3D Hilbert Canonical 8-Tier Merkle + Multi-Branch KV-Cache
    double   w6_merkle_us = 0.0;
    double   w6_kv_uncomp_us = 0.0;
    double   w6_kv_win_rate = 0.0;
    double   w6_tamper_catch = 0.0;
    bool     w6_merkle_parity = false;
    bool     w6_kv_bit_exact = false;
    // Composite score & strict audit counters
    double   composite_score = 0.0;
    uint32_t mac_errors = 0;
    uint32_t tamper_attempts = 0;
    uint32_t tamper_detected = 0;
    int      rollback_fail = 0;
    double   max_restore_err = 0.0;
};

struct LinuxBootCalibration {
    bool     passed = false;
    uint64_t mem_avail_bytes = 0;
    size_t   stage1_blocks = 0;
    size_t   stage1_particles = 0;
    double   stage1_ms = 0.0;
    bool     hilbert_4096_ok = false;
    uint32_t hilbert_max_manhattan = 0;
    bool     zeckendorf_10e15_ok = false;
    size_t   stage3_settled_blocks = 0;
    double   stage3_settled_gbps = 0.0;
    uint32_t mac_errors = 0;
};

struct SwarmResult {
    bool                 ok = false;
    int                  threads = 1;
    uint64_t             seed = 2026ull;

    int                  tier3_rounds = 0;
    double               tier3_best_val_score = 0.0;
    int                  tier3_finalists_promoted = 0;
    double               tier3_time_s = 0.0;

    int                  tier2_rounds = 0;
    double               tier2_val_initial = 0.0;
    double               tier2_val_final = 0.0;
    int                  tier2_commits = 0;
    int                  tier2_unfolds = 0;
    double               tier2_time_s = 0.0;

    double               ctrl_val_final = 0.0;
    double               ctrl_time_s = 0.0;
    double               wall_time_s = 0.0;

    LinuxBootCalibration boot_cal;
    MerkleParityReport   kernel_userspace_merkle_parity;
    OsPolicyParams       softspace_policy;
    OsPolicyParams       control_policy;
    WorkloadSuiteMetrics test_softspace;
    WorkloadSuiteMetrics test_control;

    // Strict Pure-Softspace audit gates
    bool        sha256_kat_pass = false;
    bool        siphash128_kat_pass = false;
    bool        hmac_sha256_kat_pass = false;
    bool        ephemeral_cose_key = false;
    bool        io_audit_available = false;
    uint64_t    external_disk_bytes_delta = 0;
    uint32_t    pass_h_mac_errors = 0;
    uint32_t    tamper_attempts = 0;
    uint32_t    tamper_detected = 0;
    int         rollback_memcmp_failures = 0;
    double      max_restore_abs_err = 0.0;
    size_t      xor_history_commits = 0;
    size_t      xor_history_bytes = 0;
    uint32_t    n5_tentative_xor_commits = 0;
    uint32_t    n5_bit_exact_xor_unfolds = 0;
    uint32_t    n3a_trit_verifications = 0;
    bool        history_unfold_to_mount_bit_exact = false;
    bool        policy_roundtrip_verified = false;
    bool        mmu_transparent_snap_verified = false;
    bool        mmu_uffd_wp_supported = false;
    uint32_t    mmu_hardware_faults = 0;
    double      mmu_ram_reduction_x = 1.0;
    double      mmu_rollback_us = 0.0;
    double      mmu_plain_rollback_us = 0.0;
    bool        linux_gpu_opencl_available = false;
    std::string linux_gpu_device_name;
    std::string policy_sha256;
    size_t      policy_bytes = 0;
    std::string ledger_json;
};

SwarmResult run_frac_ipr_hybrid_swarm(const SwarmConfig& cfg);

// Fail-closed `.n4ss` policy verifier & decoder (checks SHA-256 + 8x ARX MAC32 + N3a trit == VERIFIED)
bool load_verified_os_policy(
    const std::string& path,
    OsPolicyParams* out_policy,
    std::string* sha256_out = nullptr,
    uint32_t* prov_trit_out = nullptr
);

// ----------------------------------------------------------------------------
// 4. P2/P3 Resolved 144-Sphere Pathway Cache & IMP-9 224 B Seal Self-Audit
// ----------------------------------------------------------------------------

struct PathwayCacheAuditReport {
    bool     ok = false;
    uint32_t zeckendorf_nodes_verified = 0u;
    uint32_t cache_hits = 0u;
    uint32_t cache_misses = 0u;
    bool     unseen_query_refused = false;
    bool     carrier_tamper_rejected = false;
    bool     payload_tamper_rejected = false;
    bool     seal224_o_changed_exact = false;
    bool     seal224_undo_memcmp_zero = false;
    uint32_t seal224_tamper_caught = 0u;
    uint64_t storage_bytes_bypassed = 0ull;
};

bool verify_sphere144_pathway_cache_and_seal224(PathwayCacheAuditReport* report_out = nullptr);

} // namespace ss2
} // namespace frac

#endif // FRAC_SOFTSPACE2_H
