#pragma once

#include <cstdint>
#include <string>

namespace frac {
namespace gpu {

struct LinuxGpuProbeResult {
    bool dri_render_node_present = false;
    bool vulkan_loader_present = false;
    bool opencl_loader_present = false;
    bool opencl_gpu_available = false;
    bool opencl_pass_h_executed = false;
    bool opencl_pass_h_bit_exact = false;
    std::string device_name;
    uint32_t compute_units = 0u;
    uint64_t global_mem_bytes = 0ull;
    uint32_t particles_tested = 0u;
    uint32_t depth_steps = 0u;
    double kernel_ms = 0.0;
    double effective_gbps = 0.0;
    double transitions_per_sec = 0.0;
    uint32_t uncompute_errors = 0u;
};

// Runtime-probes Linux DRI render nodes, Vulkan loader, and OpenCL GPU devices via dlopen
// (zero build-time GPU SDK dependencies). If an OpenCL GPU is present, executes a real
// reversible Pass-H Feistel/XOR depth-D involution kernel on GPU and verifies bit-exact closure.
LinuxGpuProbeResult probe_and_bench_linux_gpu(uint32_t particles = 262144u, uint32_t depth_d = 128u);

std::string gpu_probe_result_to_json(const LinuxGpuProbeResult& r);

} // namespace gpu
} // namespace frac
