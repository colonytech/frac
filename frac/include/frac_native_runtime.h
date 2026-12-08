#ifndef FRAC_NATIVE_RUNTIME_H
#define FRAC_NATIVE_RUNTIME_H

// ============================================================================
// frac_native_runtime.h — Bare-Metal Native Host Execution over Softspace
//                         Cavities (`0` Boolean Gate Simulation, `0` Emulated CPU)
//
// Executes native OS binaries, shell sessions, and unmodified C99 Llama-2
// Transformer inference directly on bare-metal host CPU (`arm64` / `x86_64`)
// and native GPU (`Metal` / `CUDA` / `/dev/softspace0`), backed by the
// `16x16x16` Skilling 3D Hilbert cavity fabric, 3-stage BIOS/initcpio
// saturation at full dynamic hardware capacity, and `~10^15` B sparse elastic
// Nu pages.
// ============================================================================

#include "frac_cavity.h"
#include <cstdint>
#include <string>
#include <vector>

namespace frac {

struct FracSharedCavityHeader {
    uint64_t magic;
    uint64_t elastic_potential_bytes;
    uint64_t resident_cavity_bytes;
    uint64_t allocated_cavity_pages;
    uint64_t sparse_extended_pages;
    uint64_t on_demand_materializations;
    uint64_t vblk_total_sectors;
    uint64_t vblk_sparse_sectors;
    uint32_t stage1_saturated_particles;
    uint32_t stage2_max_capacity_proven;
    uint32_t stage3_settled_pages;
    uint32_t stage3_settled_particles;
    double   stage3_settled_gbps;
    char     ren_merkle_root[65];
    char     compute_backend[96];
    uint64_t sparse_probe_offset;
    uint64_t sparse_probe_sector;
    char     sparse_probe_payload[128];
};

struct FracNativeHostState {
    uint64_t host_epoch = 1ull;
    uint64_t resident_bytes = 0ull;
    uint64_t allocated_pages = 0ull;
    uint64_t sparse_pages = 0ull;
    char     host_arch[32]{};
    char     host_kernel[64]{};
};

struct FracNativeBootConfig {
    std::string root_dir;
    std::string shell_cmd;
    std::string snapshot_out_path;
    bool        quiet_output = false;
    bool        run_checkpoint_restore_drill = false;
};

struct FracNativeBootResult {
    bool                    ok = false;
    bool                    session_completed = false;
    int32_t                 session_exit_code = -1;
    std::string             host_sysname;
    std::string             host_arch;
    std::string             host_kernel_release;
    bool                    kernel_driver_device_present = false;
    double                  boot_wall_s = 0.0;
    double                  host_cpu_user_ms = 0.0;
    double                  host_cpu_sys_ms = 0.0;
    std::string             session_transcript;
    std::string             boot_merkle_root;
    std::string             session_merkle_root;
    std::string             mutated_merkle_root;
    std::string             restored_merkle_root;
    std::string             httpc02_sync_root;
    uint64_t                boundary_events = 0;
    uint64_t                boundary_erased_bits = 0;
    uint64_t                vblk_sparse_sectors_allocated = 0;
    uint32_t                overlay_dirty_pages_mutated = 0;
    uint64_t                restore_byte_delta = 0;
    bool                    checkpoint_drill_passed = false;
    BiosBootPipelineMetrics bios_boot;
    ElasticCavityTelemetry  elastic_mem;
};

struct FracNativeRunConfig {
    std::string              binary_path;
    std::vector<std::string> args;
    bool                     quiet_stdout = false;
};

struct FracNativeRunResult {
    bool        ok = false;
    int32_t     exit_code = -1;
    double      wall_ms = 0.0;
    double      cpu_user_ms = 0.0;
    double      cpu_sys_ms = 0.0;
    uint64_t    max_rss_bytes = 0;
    uint64_t    boundary_erased_bits = 0;
    std::string stdout_text;
    std::string initial_merkle_root;
    std::string final_merkle_root;
    std::string httpc02_sync_root;
};

struct FracNativeLlmConfig {
    std::string model_path;
    std::string prompt = "Softspace";
    uint32_t    steps = 48u;
    uint32_t    speculative_steps = 16u;
    uint32_t    metal_depth_D = 32u;
    bool        quiet_stdout = false;
    bool        verify_metal_on_checkpoint = true;
    uint32_t    ss2_branches = 8u;
    bool        enable_n2_skills = true;
};

struct FracNativeLlmResult {
    bool              ok = false;
    uint32_t          tokens_generated = 0;
    uint32_t          speculative_tokens_uncomputed = 0;
    double            wall_ms = 0.0;
    double            tokens_per_sec = 0.0;
    std::string       generated_text;
    std::string       speculative_branch_text;
    std::string       checkpoint_merkle_root;
    std::string       speculative_mutated_merkle_root;
    std::string       restored_merkle_root;
    uint32_t          speculative_dirty_pages = 0;
    uint64_t          restore_byte_delta = 0;
    bool              kv_cache_bit_exact_restored = false;
    MetalBenchMetrics metal_checkpoint_metrics;
    uint32_t          ss2_branches_evaluated = 0;
    double            ss2_winner_coherence = 0.0;
    double            ss2_baseline_coherence = 0.0;
    double            n2_skill_switch_us = 0.0;
    double            n2_skill_ram_ratio = 1.0;
    double            merkle_incremental_ms = 0.0;
    bool              merkle_incremental_parity = false;
};

FracNativeBootResult boot_native_softspace_session(
    const FracNativeBootConfig& cfg,
    FracCavityFabric* external_fabric = nullptr
);

FracNativeRunResult run_native_on_softspace(
    const FracNativeRunConfig& cfg
);

FracNativeLlmResult run_native_llm_on_softspace(
    const FracNativeLlmConfig& cfg
);

} // namespace frac

#endif // FRAC_NATIVE_RUNTIME_H
