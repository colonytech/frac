#include "frac_gpu_probe.h"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

#ifdef __linux__
#include <dlfcn.h>
#include <unistd.h>
#endif

namespace frac {
namespace gpu {

namespace {

std::string json_esc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4u);
    for (char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(c); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (static_cast<unsigned char>(c) >= 0x20u) out.push_back(c);
    }
    return out;
}

#ifdef __linux__
// Minimal OpenCL 1.2 C ABI declarations for zero-dependency dlopen runtime dispatch.
typedef int32_t cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong;
typedef uint64_t cl_bitfield;
typedef void* cl_platform_id;
typedef void* cl_device_id;
typedef void* cl_context;
typedef void* cl_command_queue;
typedef void* cl_mem;
typedef void* cl_program;
typedef void* cl_kernel;
typedef void* cl_event;

static constexpr cl_int kCL_SUCCESS = 0;
static constexpr cl_bitfield kCL_DEVICE_TYPE_GPU = (1ull << 2u);
static constexpr cl_uint kCL_DEVICE_NAME = 0x102Bu;
static constexpr cl_uint kCL_DEVICE_MAX_COMPUTE_UNITS = 0x1002u;
static constexpr cl_uint kCL_DEVICE_GLOBAL_MEM_SIZE = 0x101Fu;
static constexpr cl_bitfield kCL_MEM_READ_WRITE = (1ull << 0u);
static constexpr cl_bitfield kCL_MEM_COPY_HOST_PTR = (1ull << 5u);

typedef cl_int (*pfn_clGetPlatformIDs)(cl_uint, cl_platform_id*, cl_uint*);
typedef cl_int (*pfn_clGetDeviceIDs)(cl_platform_id, cl_bitfield, cl_uint, cl_device_id*, cl_uint*);
typedef cl_int (*pfn_clGetDeviceInfo)(cl_device_id, cl_uint, size_t, void*, size_t*);
typedef cl_context (*pfn_clCreateContext)(const intptr_t*, cl_uint, const cl_device_id*, void*, void*, cl_int*);
typedef cl_command_queue (*pfn_clCreateCommandQueue)(cl_context, cl_device_id, cl_bitfield, cl_int*);
typedef cl_program (*pfn_clCreateProgramWithSource)(cl_context, cl_uint, const char**, const size_t*, cl_int*);
typedef cl_int (*pfn_clBuildProgram)(cl_program, cl_uint, const cl_device_id*, const char*, void*, void*);
typedef cl_kernel (*pfn_clCreateKernel)(cl_program, const char*, cl_int*);
typedef cl_mem (*pfn_clCreateBuffer)(cl_context, cl_bitfield, size_t, void*, cl_int*);
typedef cl_int (*pfn_clSetKernelArg)(cl_kernel, cl_uint, size_t, const void*);
typedef cl_int (*pfn_clEnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*, const size_t*, cl_uint, const cl_event*, cl_event*);
typedef cl_int (*pfn_clEnqueueReadBuffer)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, void*, cl_uint, const cl_event*, cl_event*);
typedef cl_int (*pfn_clFinish)(cl_command_queue);
typedef cl_int (*pfn_clReleaseMemObject)(cl_mem);
typedef cl_int (*pfn_clReleaseKernel)(cl_kernel);
typedef cl_int (*pfn_clReleaseProgram)(cl_program);
typedef cl_int (*pfn_clReleaseCommandQueue)(cl_command_queue);
typedef cl_int (*pfn_clReleaseContext)(cl_context);

// Reversible depth-D Pass-H Feistel involution kernel: forward D steps, then exact inverse D steps.
static const char* kPassHOpenCLSrc =
    "inline ulong mix64(ulong x) {\n"
    "    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9UL;\n"
    "    x ^= x >> 27; x *= 0x94d049bb133111ebUL;\n"
    "    return x ^ (x >> 31);\n"
    "}\n"
    "__kernel void pass_h_reversible_roundtrip(__global ulong2* pt, uint n, uint depth) {\n"
    "    uint i = get_global_id(0);\n"
    "    if (i >= n) return;\n"
    "    ulong L = pt[i].x;\n"
    "    ulong R = pt[i].y;\n"
    "    for (uint r = 0u; r < depth; ++r) {\n"
    "        ulong f = mix64(R ^ ((ulong)i * 0x9e3779b97f4a7c15UL) ^ (ulong)r);\n"
    "        ulong nL = R;\n"
    "        ulong nR = L ^ f;\n"
    "        L = nL; R = nR;\n"
    "    }\n"
    "    for (uint r = depth; r > 0u; --r) {\n"
    "        uint rr = r - 1u;\n"
    "        ulong pR = L;\n"
    "        ulong f = mix64(pR ^ ((ulong)i * 0x9e3779b97f4a7c15UL) ^ (ulong)rr);\n"
    "        ulong pL = R ^ f;\n"
    "        L = pL; R = pR;\n"
    "    }\n"
    "    pt[i] = (ulong2)(L, R);\n"
    "}\n";
#endif

} // namespace

LinuxGpuProbeResult probe_and_bench_linux_gpu(uint32_t particles, uint32_t depth_d) {
    LinuxGpuProbeResult r{};
    r.particles_tested = particles;
    r.depth_steps = depth_d;

#ifdef __linux__
    r.dri_render_node_present = (::access("/dev/dri/renderD128", F_OK) == 0 ||
                                 ::access("/dev/dri/renderD129", F_OK) == 0);

    void* vk = ::dlopen("libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (vk != nullptr) {
        r.vulkan_loader_present = true;
        ::dlclose(vk);
    }

    void* cl = ::dlopen("libOpenCL.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!cl) cl = ::dlopen("libOpenCL.so", RTLD_LAZY | RTLD_LOCAL);
    if (!cl) {
        r.device_name = "none (CPU OpenMP+AVX2 fallback)";
        return r;
    }
    r.opencl_loader_present = true;

    auto fn_get_platforms = reinterpret_cast<pfn_clGetPlatformIDs>(::dlsym(cl, "clGetPlatformIDs"));
    auto fn_get_devices   = reinterpret_cast<pfn_clGetDeviceIDs>(::dlsym(cl, "clGetDeviceIDs"));
    auto fn_get_dev_info  = reinterpret_cast<pfn_clGetDeviceInfo>(::dlsym(cl, "clGetDeviceInfo"));
    auto fn_create_ctx    = reinterpret_cast<pfn_clCreateContext>(::dlsym(cl, "clCreateContext"));
    auto fn_create_q      = reinterpret_cast<pfn_clCreateCommandQueue>(::dlsym(cl, "clCreateCommandQueue"));
    auto fn_create_prog   = reinterpret_cast<pfn_clCreateProgramWithSource>(::dlsym(cl, "clCreateProgramWithSource"));
    auto fn_build_prog    = reinterpret_cast<pfn_clBuildProgram>(::dlsym(cl, "clBuildProgram"));
    auto fn_create_kern   = reinterpret_cast<pfn_clCreateKernel>(::dlsym(cl, "clCreateKernel"));
    auto fn_create_buf    = reinterpret_cast<pfn_clCreateBuffer>(::dlsym(cl, "clCreateBuffer"));
    auto fn_set_arg       = reinterpret_cast<pfn_clSetKernelArg>(::dlsym(cl, "clSetKernelArg"));
    auto fn_enqueue_nd    = reinterpret_cast<pfn_clEnqueueNDRangeKernel>(::dlsym(cl, "clEnqueueNDRangeKernel"));
    auto fn_read_buf      = reinterpret_cast<pfn_clEnqueueReadBuffer>(::dlsym(cl, "clEnqueueReadBuffer"));
    auto fn_finish        = reinterpret_cast<pfn_clFinish>(::dlsym(cl, "clFinish"));
    auto fn_rel_mem       = reinterpret_cast<pfn_clReleaseMemObject>(::dlsym(cl, "clReleaseMemObject"));
    auto fn_rel_kern      = reinterpret_cast<pfn_clReleaseKernel>(::dlsym(cl, "clReleaseKernel"));
    auto fn_rel_prog      = reinterpret_cast<pfn_clReleaseProgram>(::dlsym(cl, "clReleaseProgram"));
    auto fn_rel_q         = reinterpret_cast<pfn_clReleaseCommandQueue>(::dlsym(cl, "clReleaseCommandQueue"));
    auto fn_rel_ctx       = reinterpret_cast<pfn_clReleaseContext>(::dlsym(cl, "clReleaseContext"));

    if (!fn_get_platforms || !fn_get_devices || !fn_get_dev_info || !fn_create_ctx ||
        !fn_create_q || !fn_create_prog || !fn_build_prog || !fn_create_kern ||
        !fn_create_buf || !fn_set_arg || !fn_enqueue_nd || !fn_read_buf || !fn_finish) {
        r.device_name = "opencl_loader_incomplete";
        ::dlclose(cl);
        return r;
    }

    cl_uint n_plat = 0u;
    if (fn_get_platforms(0u, nullptr, &n_plat) != kCL_SUCCESS || n_plat == 0u) {
        r.device_name = "none (no OpenCL GPU ICD; CPU OpenMP+AVX2 fallback)";
        ::dlclose(cl);
        return r;
    }
    std::vector<cl_platform_id> plats(n_plat, nullptr);
    fn_get_platforms(n_plat, plats.data(), nullptr);

    cl_device_id gpu_dev = nullptr;
    for (cl_uint p = 0u; p < n_plat; ++p) {
        cl_uint n_dev = 0u;
        if (fn_get_devices(plats[p], kCL_DEVICE_TYPE_GPU, 1u, &gpu_dev, &n_dev) == kCL_SUCCESS &&
            n_dev > 0u && gpu_dev != nullptr) {
            break;
        }
        gpu_dev = nullptr;
    }
    if (!gpu_dev) {
        r.device_name = "none (no OpenCL GPU device; CPU OpenMP+AVX2 fallback)";
        ::dlclose(cl);
        return r;
    }

    r.opencl_gpu_available = true;
    char name_buf[256];
    std::memset(name_buf, 0, sizeof(name_buf));
    fn_get_dev_info(gpu_dev, kCL_DEVICE_NAME, sizeof(name_buf) - 1u, name_buf, nullptr);
    r.device_name = std::string(name_buf);
    fn_get_dev_info(gpu_dev, kCL_DEVICE_MAX_COMPUTE_UNITS, sizeof(r.compute_units), &r.compute_units, nullptr);
    fn_get_dev_info(gpu_dev, kCL_DEVICE_GLOBAL_MEM_SIZE, sizeof(r.global_mem_bytes), &r.global_mem_bytes, nullptr);

    cl_int err = kCL_SUCCESS;
    cl_context ctx = fn_create_ctx(nullptr, 1u, &gpu_dev, nullptr, nullptr, &err);
    cl_command_queue q = (ctx && err == kCL_SUCCESS) ? fn_create_q(ctx, gpu_dev, 0ull, &err) : nullptr;
    const size_t src_len = std::strlen(kPassHOpenCLSrc);
    cl_program prog = (q && err == kCL_SUCCESS) ? fn_create_prog(ctx, 1u, &kPassHOpenCLSrc, &src_len, &err) : nullptr;
    if (prog && err == kCL_SUCCESS) {
        err = fn_build_prog(prog, 1u, &gpu_dev, "", nullptr, nullptr);
    }
    cl_kernel kern = (prog && err == kCL_SUCCESS) ? fn_create_kern(prog, "pass_h_reversible_roundtrip", &err) : nullptr;

    if (kern && err == kCL_SUCCESS && particles > 0u) {
        std::vector<uint64_t> host_in(static_cast<size_t>(particles) * 2u);
        for (size_t i = 0u; i < host_in.size(); ++i) {
            host_in[i] = (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL) ^ 0x55AA55AA55AA55AAULL;
        }
        std::vector<uint64_t> host_out(host_in.size(), 0ull);
        const size_t bytes = host_in.size() * sizeof(uint64_t);
        cl_mem buf = fn_create_buf(ctx, kCL_MEM_READ_WRITE | kCL_MEM_COPY_HOST_PTR, bytes, host_in.data(), &err);
        if (buf && err == kCL_SUCCESS) {
            const cl_uint n_arg = particles;
            const cl_uint d_arg = depth_d;
            err |= fn_set_arg(kern, 0u, sizeof(cl_mem), &buf);
            err |= fn_set_arg(kern, 1u, sizeof(cl_uint), &n_arg);
            err |= fn_set_arg(kern, 2u, sizeof(cl_uint), &d_arg);
            const size_t global_sz = ((static_cast<size_t>(particles) + 63u) / 64u) * 64u;
            auto t0 = std::chrono::steady_clock::now();
            err |= fn_enqueue_nd(q, kern, 1u, nullptr, &global_sz, nullptr, 0u, nullptr, nullptr);
            err |= fn_finish(q);
            auto t1 = std::chrono::steady_clock::now();
            if (err == kCL_SUCCESS) {
                err = fn_read_buf(q, buf, 1u, 0u, bytes, host_out.data(), 0u, nullptr, nullptr);
            }
            if (err == kCL_SUCCESS) {
                r.opencl_pass_h_executed = true;
                r.kernel_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
                uint32_t errs = 0u;
                for (size_t i = 0u; i < host_in.size(); ++i) {
                    if (host_out[i] != host_in[i]) errs++;
                }
                r.uncompute_errors = errs;
                r.opencl_pass_h_bit_exact = (errs == 0u);
                const double sec = (r.kernel_ms > 1e-6) ? (r.kernel_ms / 1000.0) : 1e-6;
                const double total_trans = static_cast<double>(particles) * static_cast<double>(depth_d) * 2.0;
                r.transitions_per_sec = total_trans / sec;
                r.effective_gbps = (static_cast<double>(bytes) * 2.0) / (sec * 1e9);
            }
            if (fn_rel_mem) fn_rel_mem(buf);
        }
    }

    if (kern && fn_rel_kern) fn_rel_kern(kern);
    if (prog && fn_rel_prog) fn_rel_prog(prog);
    if (q && fn_rel_q) fn_rel_q(q);
    if (ctx && fn_rel_ctx) fn_rel_ctx(ctx);
    ::dlclose(cl);
#else
    r.device_name = "non-linux";
#endif
    return r;
}

std::string gpu_probe_result_to_json(const LinuxGpuProbeResult& r) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(3);
    oss << "{"
        << "\"dri_render_node_present\":" << (r.dri_render_node_present ? "true" : "false") << ","
        << "\"vulkan_loader_present\":" << (r.vulkan_loader_present ? "true" : "false") << ","
        << "\"opencl_loader_present\":" << (r.opencl_loader_present ? "true" : "false") << ","
        << "\"opencl_gpu_available\":" << (r.opencl_gpu_available ? "true" : "false") << ","
        << "\"opencl_pass_h_executed\":" << (r.opencl_pass_h_executed ? "true" : "false") << ","
        << "\"opencl_pass_h_bit_exact\":" << (r.opencl_pass_h_bit_exact ? "true" : "false") << ","
        << "\"device_name\":\"" << json_esc(r.device_name) << "\","
        << "\"compute_units\":" << r.compute_units << ","
        << "\"global_mem_bytes\":" << r.global_mem_bytes << ","
        << "\"particles_tested\":" << r.particles_tested << ","
        << "\"depth_steps\":" << r.depth_steps << ","
        << "\"kernel_ms\":" << r.kernel_ms << ","
        << "\"effective_gbps\":" << r.effective_gbps << ","
        << "\"transitions_per_sec\":" << std::scientific << r.transitions_per_sec << std::fixed << ","
        << "\"uncompute_errors\":" << r.uncompute_errors
        << "}";
    return oss.str();
}

} // namespace gpu
} // namespace frac
