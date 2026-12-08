#ifndef FRAC_CAVITY_H
#define FRAC_CAVITY_H

// ============================================================================
// frac_cavity.h — Softspace Elastic Cavity Paging, Skilling 3D Hilbert Lattice,
//                 8-Tier 4-ary SHA-256 Merkle Sealing, Deterministic CBOR/COSE,
//                 Reversible Overlays, ~10^15 Elastic Capacity, and BIOS 3-Stage
//                 Apple Silicon Metal Pass H Engine
//
// Implements IETF Internet-Draft `draft-lmtlssss-softspace-00`
// ============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace frac {

static constexpr uint32_t FRAC_HILBERT_AXIS_BITS         = 4u;
static constexpr uint32_t FRAC_HILBERT_AXIS_LEN          = 16u;
static constexpr uint32_t FRAC_HILBERT_SITES             = 4096u; // 16 x 16 x 16 primary cube
static constexpr uint32_t FRAC_PAGE_BYTES                = 4096u; // 4 KiB per Linux guest page
static constexpr uint32_t FRAC_RAM_BASE                  = 0x80000000u;
static constexpr uint32_t FRAC_RAM_BYTES                 = FRAC_HILBERT_SITES * FRAC_PAGE_BYTES; // 16 MiB dense window
static constexpr uint32_t FRAC_PARTICLES_PER_PAGE        = 592u;  // 74 x 8-particle cavities (4,144 payload bytes)
static constexpr uint32_t FRAC_TOTAL_PARTICLES           = FRAC_HILBERT_SITES * FRAC_PARTICLES_PER_PAGE; // 2,424,832
static constexpr double   FRAC_PASS_H_BITS_PER_PT        = 57.584962500721156; // 56 bits + log2(3) trit

// Maximum addressable elastic Softspace capacity across the reversible depth/Hilbert lattice (10^15 B = 1.00 PB)
static constexpr uint64_t FRAC_ELASTIC_POTENTIAL_BYTES     = 1000000000000000ULL;
static constexpr uint64_t FRAC_ELASTIC_POTENTIAL_PAGES     = FRAC_ELASTIC_POTENTIAL_BYTES / FRAC_PAGE_BYTES; // 244,140,625,000
static constexpr uint64_t FRAC_ELASTIC_POTENTIAL_PARTICLES = FRAC_ELASTIC_POTENTIAL_PAGES * FRAC_PARTICLES_PER_PAGE;
static constexpr uint64_t FRAC_ELASTIC_VBLK_SECTORS        = FRAC_ELASTIC_POTENTIAL_BYTES / 512ULL; // 1,953,125,000,000

static constexpr std::array<uint32_t, 8> FRAC_MERKLE_TIER_LABELS = {
    100u, 94u, 42u, 33u, 23u, 18u, 7u, 1u
};

struct alignas(16) SoftspaceParticleHost {
    float    xv;
    float    yv;
    float    zv;
    uint32_t ring_half2_bits; // packed IEEE-754 binary16 (x_ring, y_ring)
};
static_assert(sizeof(SoftspaceParticleHost) == 16, "SoftspaceParticleHost must be 16 bytes");

struct HilbertLatticeAddress {
    uint16_t              ordinal = 0;          // 0..4095 inside 16x16x16 cube
    std::array<uint8_t,3> xyz{0, 0, 0};         // Skilling 3D coordinates (x,y,z) in 0..15
    std::vector<uint32_t> zeckendorf_terms;     // Canonical non-adjacent Fibonacci terms
    uint8_t               vessel_d12 = 0;       // ordinal mod 12
    uint32_t              byte_length = FRAC_PAGE_BYTES;
    std::array<uint8_t,32> raw_payload_sha256{};
};

struct MerkleSibling {
    uint8_t                slot = 0; // 0..3
    std::array<uint8_t,32> digest{};
};

struct MerkleTierStep {
    uint32_t                   tier_label = 0;  // (100,94,42,33,23,18,7,1)
    uint8_t                    target_pos = 0;  // 0..3
    std::vector<MerkleSibling> siblings;
};

struct EightTierMerkleProof {
    HilbertLatticeAddress        leaf;
    std::array<MerkleTierStep,8> steps;
    std::array<uint8_t,32>       expected_root{};
};

struct SoftspaceBoundaryDescriptor {
    std::string            schema_id = "aquarius.softspace.v1";
    std::string            substrate_id = "frac.linux-native.softspace-pass-h";
    std::string            provenance_tag = "measured"; // "proved" | "measured"
    std::array<uint8_t,32> interior_bijection_spec_sha256{};
    std::array<uint8_t,32> payload_merkle_root{};
    uint64_t               active_chain_height = 1;
    std::array<uint8_t,32> active_chain_tip{};
    uint64_t               boundary_erasure_bits_per_pass = 0;
    double                 wall_energy_millijoules_per_pass = 0.0;
    std::string            formal_checker_uri = "doi:10.5281/zenodo.24782017";
};

struct ReversibleOverlayRecord {
    uint64_t               chain_height = 1;
    std::array<uint8_t,32> parent_block_hash{};
    HilbertLatticeAddress  target_leaf;
    uint32_t               superblock_index = 0;
    uint8_t                element_index = 0;
    float                  delta_f32 = 0.0f;
    uint32_t               xor_mask_u32 = 0u;
    bool                   use_xor_uncompute = true;
    bool                   uncompute_zero_drift_verified = false;
};

struct FailClosedVerifyResult {
    bool        ok = false;
    bool        cose_sig_ok = false;
    bool        hilbert_inverse_ok = false;
    bool        merkle_inclusion_ok = false;
    bool        tamper_free_ok = false;
    bool        overlay_zero_drift_ok = false;
    double      restore_abs_err = 0.0;
    std::string detail;
};

struct ElasticCavityTelemetry {
    uint64_t elastic_potential_bytes = FRAC_ELASTIC_POTENTIAL_BYTES;
    uint64_t elastic_potential_pages = FRAC_ELASTIC_POTENTIAL_PAGES;
    uint64_t elastic_potential_particles = FRAC_ELASTIC_POTENTIAL_PARTICLES;
    uint64_t allocated_cavity_pages = 0;
    uint64_t primary_resident_pages = 0;
    uint64_t sparse_extended_pages = 0;
    uint64_t resident_cavity_bytes = 0;
    uint64_t resident_pass_h_particles = 0;
    uint64_t resident_pass_h_bytes = 0;
    uint64_t unallocated_elastic_bytes = FRAC_ELASTIC_POTENTIAL_BYTES;
    uint64_t on_demand_materializations = 0;
    uint32_t stage3_active_volume_pages = 0;
    uint32_t stage3_active_volume_particles = 0;
    double   stage3_active_throughput_gbps = 0.0;
};

struct VolumeSweepPoint {
    uint32_t pages = 0;
    uint32_t cavities = 0;
    uint32_t particles = 0;
    double   working_set_mib = 0.0;
    double   dispatch_ms = 0.0;
    double   cavities_per_sec = 0.0;
    double   particles_per_sec = 0.0;
    double   effective_gbps = 0.0;
};

struct BiosBootPipelineMetrics {
    bool     executed = false;
    bool     all_stages_ok = false;
    std::string firmware_mode = "Limine-UEFI-BIOS+initcpio-Native-3Stage";
    std::string compute_backend;

    // Stage 1: Saturate Boot Particles (GPU / CPU)
    uint64_t detected_gpu_budget_bytes = 0;
    uint32_t stage1_saturated_pages = 0;
    uint32_t stage1_saturated_cavities = 0;
    uint32_t stage1_saturated_particles = 0;
    double   stage1_saturated_mib = 0.0;
    double   stage1_saturate_ms = 0.0;
    uint32_t stage1_interior_erasure_bits = 0;

    // Stage 2: Prove Maximum Capacity (~10^15 B) & Merkle/Zero-Drift POST
    bool     stage2_max_capacity_proven = false;
    uint64_t stage2_proven_elastic_bytes = FRAC_ELASTIC_POTENTIAL_BYTES;
    uint64_t stage2_proven_elastic_pages = FRAC_ELASTIC_POTENTIAL_PAGES;
    uint32_t stage2_decode_errors = 0;
    uint32_t stage2_uncompute_errors = 0;
    uint32_t stage2_ieee754_restore_errors = 0;
    double   stage2_restore_abs_err = 0.0;
    double   stage2_post_ms = 0.0;
    std::string stage2_post_merkle_root;

    // Stage 3: Dynamic Fastest Engine Volume Auto-Settlement
    std::vector<VolumeSweepPoint> stage3_sweep;
    uint32_t stage3_settled_pages = 0;
    uint32_t stage3_settled_cavities = 0;
    uint32_t stage3_settled_particles = 0;
    double   stage3_settled_mib = 0.0;
    double   stage3_settled_cavities_per_sec = 0.0;
    double   stage3_settled_gbps = 0.0;
    uint64_t stage3_elastic_headroom_bytes = 0;
};

struct MetalBenchMetrics {
    bool     available = false;
    std::string device_name;
    uint32_t pages_encoded = 0;
    uint32_t total_particles = 0;
    uint32_t depth_steps = 0;
    double   resident_metal_mib = 0.0;
    double   process_rss_mib = 0.0;
    double   encode_gpu_ms = 0.0;
    double   reversible_pass_gpu_ms = 0.0;
    double   decode_gpu_ms = 0.0;
    double   effective_bandwidth_gbps = 0.0;
    double   particle_transitions_per_sec = 0.0;
    uint32_t pass_h_decode_errors = 0;
    uint32_t state_uncompute_errors = 0;
    uint32_t coord_ieee754_restore_errors = 0;
    uint32_t decoded_byte_mismatches = 0;
    float    weight_base_f32 = 0.0f;
    float    overlay_delta_f32 = 0.0f;
    float    weight_effective_f32 = 0.0f;
    float    weight_restored_f32 = 0.0f;
    double   restore_abs_err = 0.0;
    std::string tau0_particle_sha256;
    std::string restored_particle_sha256;
    std::string httpc02_frame_sha256;
};

// Skilling (2004) 3D Hilbert Bijection & Zeckendorf Addressing
void hilbert_ordinal_to_xyz(uint16_t ordinal, uint8_t xyz_out[3]);
uint16_t hilbert_xyz_to_ordinal(const uint8_t xyz[3]);
bool verify_hilbert_cube_bijection(uint32_t* max_manhattan_out = nullptr);
std::vector<uint32_t> zeckendorf_encode(uint32_t n);
uint32_t zeckendorf_decode(const std::vector<uint32_t>& terms, bool* valid_non_adjacent = nullptr);
std::vector<uint64_t> zeckendorf_encode_u64(uint64_t n);
uint64_t zeckendorf_decode_u64(const std::vector<uint64_t>& terms, bool* valid_non_adjacent = nullptr);

// CPU Pass H 57.585-bit Particle Codec (matches Metal GPU bit-for-bit)
SoftspaceParticleHost pass_h_encode_cpu(uint64_t bits56, uint32_t trit, uint32_t gidx, uint32_t step_u);
uint64_t pass_h_decode_cpu(SoftspaceParticleHost pt, uint32_t gidx, uint32_t step_u, uint32_t* trit_out);

// Deterministic CBOR (RFC 8949) & COSE_Sign1 (RFC 9052)
std::vector<uint8_t> encode_cbor_hilbert_address(const HilbertLatticeAddress& addr);
std::vector<uint8_t> encode_cbor_boundary_descriptor(const SoftspaceBoundaryDescriptor& desc);
std::vector<uint8_t> encode_cbor_overlay_record(const ReversibleOverlayRecord& rec);
std::vector<uint8_t> sign_cose_sign1_descriptor(const SoftspaceBoundaryDescriptor& desc,
                                                const uint8_t secret_key[32]);
bool verify_cose_sign1_descriptor(const std::vector<uint8_t>& cose_bytes,
                                  const uint8_t secret_key[32],
                                  std::vector<uint8_t>* payload_cbor_out = nullptr);

// Eight-Tier 4-ary SHA-256 Merkle Tree over 4,096 Skilling Hilbert Pages
class EightTierMerkleTree {
public:
    void build_from_ram(const uint8_t* ram_16mb, double* elapsed_ms_out = nullptr);
    void update_leaf(uint16_t ordinal, const uint8_t* raw_page_bytes);
    void update_dirty_pages(const uint8_t* ram_16mb, const std::vector<uint16_t>& dirty_ords,
                            double* elapsed_ms_out = nullptr);
    bool verify_incremental_parity(const uint8_t* ram_16mb) const;
    bool is_built() const { return built_; }
    const std::array<uint8_t,32>& root() const { return root_; }
    std::string root_hex() const;
    const HilbertLatticeAddress& leaf_address(uint16_t ordinal) const { return leaves_[ordinal]; }
    EightTierMerkleProof prove(uint16_t ordinal) const;
    static bool verify_proof(const EightTierMerkleProof& proof, const uint8_t* raw_page_bytes);

private:
    std::array<HilbertLatticeAddress, FRAC_HILBERT_SITES> leaves_{};
    std::vector<std::vector<std::array<uint8_t,32>>>      tier_nodes_;
    std::array<uint8_t,32>                                root_{};
    bool                                                  built_ = false;
};

// Five Fail-Closed Softspace Relying-Party Checks (Section 6 of draft-lmtlssss-softspace-00)
FailClosedVerifyResult verify_five_fail_closed_checks(
    const std::vector<uint8_t>& cose_descriptor,
    const uint8_t secret_key[32],
    const EightTierMerkleProof& proof,
    const uint8_t* raw_page_bytes,
    ReversibleOverlayRecord* optional_overlay = nullptr,
    float* optional_target_f32_slot = nullptr
);

struct SparseElasticPage {
    bool created_in_overlay = false;
    std::array<uint8_t, FRAC_PAGE_BYTES> base{};
    std::array<uint8_t, FRAC_PAGE_BYTES> active{};
    std::array<uint8_t, FRAC_PAGE_BYTES> xor_delta{};
};

// Dynamically Elastic Softspace Cavity Memory Fabric (~10^15 B Potential Capacity)
class FracCavityFabric {
public:
    FracCavityFabric();
    ~FracCavityFabric();

    uint8_t* active_ram() { return active_ram_.data(); }
    const uint8_t* active_ram() const { return active_ram_.data(); }
    const uint8_t* base_ram() const { return base_ram_.data(); }

    // Seal current active state as the immutable Hilbert base checkpoint + 8-tier Merkle root
    void seal_checkpoint(uint64_t chain_height, uint64_t boundary_erasure_bits, double* merkle_ms = nullptr);

    // Primary guest physical address writes/reads
    void write_guest_bytes(uint32_t guest_paddr, const void* src, size_t len);
    void read_guest_bytes(uint32_t guest_paddr, void* dst, size_t len) const;

    // 64-bit Elastic Softspace read/write across [0 .. 10^15 - 1] bytes (lazy on-demand page materialization)
    bool write_elastic_bytes(uint64_t elastic_offset, const void* src, size_t len);
    bool read_elastic_bytes(uint64_t elastic_offset, void* dst, size_t len) const;

    // Re-scan primary RAM window and compute exact elastic vs resident telemetry
    void refresh_primary_residency();
    void touch_primary_page(uint16_t page_ord);
    ElasticCavityTelemetry query_elastic_telemetry() const;
    void set_stage3_settled_volume(uint32_t pages, uint32_t particles, double gbps);
    const BiosBootPipelineMetrics& bios_boot_metrics() const { return bios_metrics_; }
    void set_bios_boot_metrics(const BiosBootPipelineMetrics& m);

    // Begin / uncompute reversible overlay epoch (restores both primary & sparse 10^15 pages with 0 drift)
    void begin_overlay_epoch();
    void sync_overlay_from_active_ram();
    uint32_t dirty_overlay_pages() const {
        return static_cast<uint32_t>(page_xor_overlays_.size() + sparse_dirty_count_);
    }
    uint64_t uncompute_overlay_to_base(); // returns residual byte delta vs base (must be 0)

    // Apply & uncompute explicit float32 tensor overlay (`w_eff = w_base + delta_f32`)
    ReversibleOverlayRecord apply_and_verify_f32_overlay(uint32_t guest_paddr_aligned4, float delta_f32,
                                                         float* base_out, float* eff_out, float* restored_out,
                                                         double* abs_err_out);

    const EightTierMerkleTree& merkle() const { return merkle_; }
    const SoftspaceBoundaryDescriptor& descriptor() const { return descriptor_; }
    const std::vector<uint8_t>& cose_envelope() const { return cose_envelope_; }
    const uint8_t* boundary_key() const { return boundary_key_.data(); }
    bool ephemeral_key_active() const { return ephemeral_key_active_; }

    // Boundary ledger & HTTPC02 co-rotating root
    void record_boundary_event(const void* obs_bytes, size_t obs_len, uint64_t erased_bits, uint64_t insns);
    uint64_t boundary_events() const { return boundary_events_; }
    uint64_t boundary_erased_bits() const { return boundary_erased_bits_; }
    uint64_t interior_bijective_steps() const { return interior_bijective_steps_; }
    void add_interior_steps(uint64_t n) { interior_bijective_steps_ += n; }
    std::string httpc02_sync_root_hex() const;
    const std::array<uint8_t, 4096>& last_httpc02_frame() const { return last_httpc02_frame_; }

    // Disk snapshot save / restore (.fracsnap)
    bool save_snapshot_file(const std::string& path, const void* arch_state, size_t arch_state_len) const;
    bool load_snapshot_file(const std::string& path, void* arch_state_out, size_t arch_state_len);

private:
    std::vector<uint8_t> base_ram_;
    std::vector<uint8_t> active_ram_;
    std::array<bool, FRAC_HILBERT_SITES> primary_resident_bitmap_{};
    uint64_t primary_resident_count_ = 0;
    uint64_t on_demand_materializations_ = 0;

    // Sparse on-demand Pass H cavity pages across [16 MiB .. 10^15 B]
    std::unordered_map<uint64_t, SparseElasticPage> sparse_extended_pages_;
    size_t sparse_dirty_count_ = 0;

    bool overlay_active_ = false;
    std::unordered_map<uint16_t, std::array<uint8_t, FRAC_PAGE_BYTES>> page_xor_overlays_;

    uint32_t stage3_active_pages_ = 1024u;
    uint32_t stage3_active_particles_ = 1024u * FRAC_PARTICLES_PER_PAGE;
    double   stage3_active_gbps_ = 0.0;
    BiosBootPipelineMetrics bios_metrics_{};

    EightTierMerkleTree         merkle_;
    SoftspaceBoundaryDescriptor descriptor_;
    std::vector<uint8_t>        cose_envelope_;
    std::array<uint8_t,32>      boundary_key_{};
    bool                        ephemeral_key_active_ = false;

    uint64_t interior_bijective_steps_ = 0;
    uint64_t boundary_events_ = 0;
    uint64_t boundary_erased_bits_ = 0;
    std::array<uint8_t,32> world_id_{};
    std::array<uint8_t,32> lease_id_{};
    std::array<uint8_t,32> httpc02_sync_root_{};
    std::array<uint8_t,4096> last_httpc02_frame_{};
};

// Native Apple Silicon Metal Pass H Cavity Residency & Reversible Depth Engine
MetalBenchMetrics run_metal_pass_h_cavity_residency(
    const uint8_t* guest_ram_16mb,
    uint32_t num_pages_to_encode,
    uint32_t reversible_depth_D,
    uint32_t target_f32_page_ord,
    uint32_t target_f32_word_ofs,
    float    overlay_delta_f32
);

// 3-Stage BIOS/EFI Boot Pipeline: Stage 1 Saturate -> Stage 2 Prove ~10^15 -> Stage 3 Sweep & Settle
BiosBootPipelineMetrics run_bios_3stage_boot_pipeline(FracCavityFabric& fabric);

} // namespace frac

#endif // FRAC_CAVITY_H
