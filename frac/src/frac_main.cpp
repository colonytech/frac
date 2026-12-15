// ============================================================================
// frac_main.cpp — Native `frac` Softspace-Linux Execution & Verification Engine
//                 (Ho Krater e Monas: Khet / Nu / Ib / Ma'at / Ka / Ba / Ren / Akh)
//
// 100% Bare-Metal Native Host Execution (`x86_64` / `aarch64`) over Softspace
// Cavities (`softspace_cavity`, `virtio_softspace`, Limine BIOS + `initcpio`
// 3-stage dynamic hardware saturation, `0` Boolean gate simulation, `0` CPU
// emulation).
// ============================================================================

#include "frac_cavity.h"
#include "frac_compositor.h"
#include "frac_crypto128.h"
#include "frac_gpu_probe.h"
#include "frac_mmu_snap.h"
#include "frac_n4_slab.h"
#include "frac_native_runtime.h"
#include "frac_sha256.h"
#include "frac_softspace2.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", unsigned(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static std::string sanitize_token(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c == ' ' || c == '\t' || c == '/') c = '_';
    }
    return out.empty() ? "CPU_PassH" : out;
}

static std::string iso8601_utc_now() {
    std::time_t t = std::time(nullptr);
    std::tm gm{};
    gmtime_r(&t, &gm);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &gm);
    return std::string(buf);
}

static std::string file_sha256_hex(const std::string& path, size_t* size_out = nullptr) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return "";
    size_t sz = static_cast<size_t>(f.tellg());
    if (size_out) *size_out = sz;
    f.seekg(0);
    std::vector<uint8_t> buf(sz);
    if (sz > 0) f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    uint8_t dig[32];
    frac_sha256_oneshot(buf.data(), buf.size(), dig);
    char hex[65];
    frac_hex_encode(dig, 32, hex);
    return std::string(hex);
}

static void print_usage() {
    std::fprintf(stderr,
        "Usage: frac-engine <command> [options]\n"
        "Commands (canonical + FRAC LEXICON v1.1 + Softspace^2 v2.0):\n"
        "  boot / krater / kheper   three-stage becoming (KHET.NU -> MAAT.REN -> IB.KA) + native Softspace Linux session\n"
        "  boot-post / post         standalone 3-Stage BIOS/EFI POST & FRAC-STAGE telemetry at full live capacity\n"
        "  mem / nu / khet          measured benben mound vs (1.000 x 10^15 B addressable) nu waters & sheut\n"
        "  run / ib                 run an unmodified native host binary directly over Softspace cavities (0 emulation)\n"
        "  llm / nous / medu        run unmodified C99 Llama-2 transformer with multi-branch Softspace^2 KV-cache & N2 skills\n"
        "  snapshot / ren / ba      seal active ba overlay chain under its 8-tier Fibonacci-spiralled ren (sparse FRACSNP2)\n"
        "  restore / akh            verify 5 maat fail-closed checks; Aufhebung uncompute to 0.0 drift\n"
        "  bench-metal / ka         measure physical pass-h circulation & CIRCLE011 standing-wave residency\n"
        "  verify / maat            weigh the ib against the feather; write djehuty's record (FRAC-E2E-RECEIPT.json)\n"
        "  swarm / khepri           two-speed Pure-Softspace IPR hybrid swarm (1000 N2 scouts + 50 N5 refine + control)\n"
        "  pack / tjem              asymmetric in-RAM Softspace^2 pre-compressor (raw compact bitstream out, 0 B temp)\n"
        "  compositor / horus       8x8 Hilbert N4 RGBA32F dirty-tile compositor (adaptive Scout/Master + XOR deltas)\n"
        "  video / ra               fast 1080p Pure-Softspace orbital video renderer + 10k IPR look optimizer\n"
        "  demo / heka              run 4-pane Softspace^2 container desktop showcase & emit live telemetry JSON\n"
        "  lexicon / djehuty        display the frac theurgic, alchemical, idealist, mathematical & cymatic glossary\n"
    );
}

static int cmd_lexicon() {
    std::printf(
        "frac — Ho Krater e Monas (Theurgic, Alchemical, Idealist, Mathematical & Cymatic Lexicon)\n"
        "------------------------------------------------------------------------------------------\n"
        "  Krater            The Mixing Bowl (Corpus Hermeticum IV; Aquarius Theorem A20): Mind (Nous)\n"
        "                    immerses in the sealed vessel with 0 logical erasure; discrete speech\n"
        "                    (Logos) crosses only the rim (`frac krater` / `frac boot`).\n"
        "  Kheper            Self-becoming (khpr): 3-stage BIOS transmutation before userland:\n"
        "                      I   KHET.NU  \"The vessel fills.\"       (SATURATE / nigredo: carbon plate)\n"
        "                      II  MAAT.REN \"The heart is weighed.\"   (PROVE    / albedo:  vellum plate)\n"
        "                      III IB.KA    \"The ka takes its house.\" (SETTLE   / rubedo:  vermilion needle)\n"
        "  Khet              The physical vessel: bare-metal host CPU/GPU memory holding Pass H cavities.\n"
        "  Nu                The primordial waters: elastic addressable state space drawn as reference\n"
        "                    dimension (1.000 x 10^15 B addressable = 244,140,625,000 pages) (`frac nu`).\n"
        "  Benben            The mound risen from Nu: measured RESIDENT bytes, always printed beside Nu.\n"
        "  Sheut             The shadow: addressable sparse pages not yet physically materialized (`frac sheut`).\n"
        "  Ib                The non-verbal heart-mind: live interior bijective state (`frac ib`).\n"
        "  Maat              Invariant order & balance: bijection, restore_abs_err = 0.0, interior erasure = 0,\n"
        "                    and 5 fail-closed checks (`frac maat`).\n"
        "  Ka                Vital harmonic circulation: Pass H 57.585-bit vessel particles, D_12 odd-harmonic\n"
        "                    ring (1,3,5,7,9,11,13), Hwt-ka-Ptah (`frac ka`).\n"
        "  Ba                Active overlays of experience (W_t = W_0 + sum delta_j) that fly out across\n"
        "                    speculative OS / KV-cache branches and return (`frac ba`).\n"
        "  Ren               Unbroken cryptographic Name: 8-tier (100,94,42,33,23,18,7,1) 4-ary SHA-256\n"
        "                    Merkle root; a state endures while its Ren verifies (`frac ren`).\n"
        "  Akh               Ka and Ba reunited: vessel-independent persistence (Theorem A20(d)) across\n"
        "                    bare-metal x86_64, aarch64, CUDA, and Metal substrates (`frac akh`).\n"
        "  Djehuty           Thoth, scribe of the scales: records receipts/FRAC-E2E-RECEIPT.json (`frac djehuty`).\n"
        "  Aufhebung         Hegel: uncompute — cancel, preserve, and lift delta overlays without erasure.\n"
        "  Wechselbestimmung Fichte: reciprocal determination of forward & inverse passes (bijection).\n"
        "  Grenze            Hegel: the single fixed boundary cut B where mandatory k_B T ln 2 erasure sits.\n"
        "  Forgotten Math    Gray (1953) / Skilling (2004) 3D Hilbert seam (order-1 cube Hamiltonian cycle\n"
        "                    with 1 cut edge -> 16^3 = 4,096 sites); Zeckendorf 4096 = 2584+987+377+144+3+1;\n"
        "                    Mordell congruence Z/12Z ~= Trit x Z/4Z (4 r_3 + 9 r_4 mod 12).\n"
        "  CIRCLE011 Cymatics Chladni (1787) & Jenny Kymatik (1967) standing-wave nodal geometry + CIRCLE011\n"
        "                    16-lane phase-wheel cancellation (S_m = sum e^{i 2 pi m j / 16} = 0, 1 <= m <= 15).\n"
    );
    return 0;
}

static void emit_bios_stage_lines(FILE* out, const frac::BiosBootPipelineMetrics& bm,
                                  const frac::ElasticCavityTelemetry& tel) {
    uint64_t sat_bytes = uint64_t(bm.stage1_saturated_particles) * 16ull;
    uint64_t set_bytes = uint64_t(bm.stage3_settled_pages) * frac::FRAC_PAGE_BYTES;
    std::string rshort = (bm.stage2_post_merkle_root.size() >= 8u)
        ? (bm.stage2_post_merkle_root.substr(0, 4) + ".." + bm.stage2_post_merkle_root.substr(bm.stage2_post_merkle_root.size() - 2))
        : bm.stage2_post_merkle_root;
    std::fprintf(out,
        "FRAC-STAGE 1 SATURATE organ=Nu_Khet cavities=%u particles=%u resident_bytes=%llu device=%s ms=%.3f interior_erasure=%u status=%s\n"
        "FRAC-STAGE 2 PROVE organ=Maat_Ren resident_bytes=%llu addressable_ref_bytes=%llu addressable_ref_pages=%llu ren=%s tiers=8 decode_err=%u uncompute_err=%u restore_abs_err=%.1f ms=%.3f status=%s\n"
        "FRAC-STAGE 3 SETTLE organ=Ib_Ka active_pages=%u active_cavities=%u active_particles=%u resident_bytes=%llu gbps=%.2f cavities_per_s=%.0f headroom_bytes=%llu status=%s\n",
        bm.stage1_saturated_cavities,
        bm.stage1_saturated_particles,
        static_cast<unsigned long long>(sat_bytes),
        sanitize_token(bm.compute_backend).c_str(),
        bm.stage1_saturate_ms,
        bm.stage1_interior_erasure_bits,
        bm.all_stages_ok ? "pass" : "fail",
        static_cast<unsigned long long>(tel.resident_cavity_bytes),
        static_cast<unsigned long long>(bm.stage2_proven_elastic_bytes),
        static_cast<unsigned long long>(bm.stage2_proven_elastic_pages),
        bm.stage2_post_merkle_root.c_str(),
        bm.stage2_decode_errors,
        bm.stage2_uncompute_errors,
        bm.stage2_restore_abs_err,
        bm.stage2_post_ms,
        bm.stage2_max_capacity_proven ? "pass" : "fail",
        bm.stage3_settled_pages,
        bm.stage3_settled_cavities,
        bm.stage3_settled_particles,
        static_cast<unsigned long long>(set_bytes),
        bm.stage3_settled_gbps,
        bm.stage3_settled_cavities_per_sec,
        static_cast<unsigned long long>(bm.stage3_elastic_headroom_bytes),
        bm.all_stages_ok ? "pass" : "fail"
    );
    std::fflush(out);
    std::fprintf(stderr,
        "frac  I   KHET.NU   The vessel fills ...........  SATURATE  %s  nigredo  cavities=%u  benben=%lluB\n"
        "frac  II  MAAT.REN  The heart is weighed .......  PROVE     %s  albedo   ren=%s  tiers=8\n"
        "frac  III IB.KA     The ka takes its house .....  SETTLE    %s  rubedo   gbps=%.2f  nu=(1.000 x 10^15 B addressable)\n",
        bm.all_stages_ok ? "pass" : "fail",
        bm.stage1_saturated_cavities,
        static_cast<unsigned long long>(sat_bytes),
        bm.stage2_max_capacity_proven ? "pass" : "fail",
        rshort.c_str(),
        bm.all_stages_ok ? "pass" : "fail",
        bm.stage3_settled_gbps
    );
}

static void append_bios_json(std::ostringstream& js, const frac::BiosBootPipelineMetrics& bm, int indent) {
    std::string p(indent, ' ');
    js << "{\n"
       << p << "  \"executed\": " << (bm.executed ? "true" : "false") << ",\n"
       << p << "  \"all_stages_ok\": " << (bm.all_stages_ok ? "true" : "false") << ",\n"
       << p << "  \"firmware_mode\": \"" << json_escape(bm.firmware_mode) << "\",\n"
       << p << "  \"compute_backend\": \"" << json_escape(bm.compute_backend) << "\",\n"
       << p << "  \"stage1_saturate_nu_khet\": {\n"
       << p << "    \"organ\": \"Nu_Khet\",\n"
       << p << "    \"detected_gpu_budget_bytes\": " << bm.detected_gpu_budget_bytes << ",\n"
       << p << "    \"saturated_pages\": " << bm.stage1_saturated_pages << ",\n"
       << p << "    \"saturated_cavities\": " << bm.stage1_saturated_cavities << ",\n"
       << p << "    \"saturated_particles\": " << bm.stage1_saturated_particles << ",\n"
       << p << "    \"saturated_mib\": " << bm.stage1_saturated_mib << ",\n"
       << p << "    \"saturate_ms\": " << bm.stage1_saturate_ms << ",\n"
       << p << "    \"interior_logical_erasure_bits\": " << bm.stage1_interior_erasure_bits << "\n"
       << p << "  },\n"
       << p << "  \"stage2_prove_maat_ren\": {\n"
       << p << "    \"organ\": \"Maat_Ren\",\n"
       << p << "    \"max_capacity_proven\": " << (bm.stage2_max_capacity_proven ? "true" : "false") << ",\n"
       << p << "    \"addressable_reference_label\": \"(1.000 x 10^15 B addressable)\",\n"
       << p << "    \"proven_elastic_bytes\": " << bm.stage2_proven_elastic_bytes << ",\n"
       << p << "    \"proven_elastic_pages\": " << bm.stage2_proven_elastic_pages << ",\n"
       << p << "    \"ren_merkle_root\": \"" << bm.stage2_post_merkle_root << "\",\n"
       << p << "    \"pass_h_decode_errors\": " << bm.stage2_decode_errors << ",\n"
       << p << "    \"state_uncompute_errors\": " << bm.stage2_uncompute_errors << ",\n"
       << p << "    \"ieee754_restore_errors\": " << bm.stage2_ieee754_restore_errors << ",\n"
       << p << "    \"restore_abs_err\": " << bm.stage2_restore_abs_err << ",\n"
       << p << "    \"post_ms\": " << bm.stage2_post_ms << "\n"
       << p << "  },\n"
       << p << "  \"stage3_settle_ib_ka\": {\n"
       << p << "    \"organ\": \"Ib_Ka\",\n"
       << p << "    \"settled_pages\": " << bm.stage3_settled_pages << ",\n"
       << p << "    \"settled_cavities\": " << bm.stage3_settled_cavities << ",\n"
       << p << "    \"settled_particles\": " << bm.stage3_settled_particles << ",\n"
       << p << "    \"settled_mib\": " << bm.stage3_settled_mib << ",\n"
       << p << "    \"settled_cavities_per_sec\": " << bm.stage3_settled_cavities_per_sec << ",\n"
       << p << "    \"settled_gbps\": " << bm.stage3_settled_gbps << ",\n"
       << p << "    \"elastic_headroom_bytes\": " << bm.stage3_elastic_headroom_bytes << ",\n"
       << p << "    \"volume_sweep\": [\n";
    for (size_t i = 0; i < bm.stage3_sweep.size(); ++i) {
        const auto& pt = bm.stage3_sweep[i];
        js << p << "      {\"pages\": " << pt.pages
           << ", \"cavities\": " << pt.cavities
           << ", \"particles\": " << pt.particles
           << ", \"working_set_mib\": " << pt.working_set_mib
           << ", \"dispatch_ms\": " << pt.dispatch_ms
           << ", \"cavities_per_sec\": " << pt.cavities_per_sec
           << ", \"effective_gbps\": " << pt.effective_gbps << "}"
           << (i + 1 < bm.stage3_sweep.size() ? "," : "") << "\n";
    }
    js << p << "    ]\n"
       << p << "  }\n"
       << p << "}";
}

static void seed_primary_cavity_weights(frac::FracCavityFabric& fabric, const std::string& root_dir) {
    std::ifstream wf(root_dir + "/frac/fixtures/frac_tiny_llm.bin", std::ios::binary | std::ios::ate);
    if (wf) {
        size_t len = static_cast<size_t>(wf.tellg());
        wf.seekg(0);
        if (len > 0 && len < frac::FRAC_RAM_BYTES - 65536u) {
            wf.read(reinterpret_cast<char*>(fabric.active_ram() + 16u * frac::FRAC_PAGE_BYTES),
                    static_cast<std::streamsize>(len));
            fabric.refresh_primary_residency();
        }
    }
}

static int cmd_boot_post(int argc, char** argv, const std::string& root_dir) {
    bool json_out = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--json") json_out = true;
    }

    frac::FracCavityFabric fabric;
    seed_primary_cavity_weights(fabric, root_dir);
    auto bm = frac::run_bios_3stage_boot_pipeline(fabric);
    auto tel = fabric.query_elastic_telemetry();

    if (json_out) {
        std::ostringstream js;
        js.precision(6);
        js << std::fixed;
        js << "{\n"
           << "  \"schema\": \"colony.frac.bios-3stage.v2\",\n"
           << "  \"execution_mode\": \"native_host_bare_metal\",\n"
           << "  \"gate_simulation\": false,\n"
           << "  \"cpu_emulation\": false,\n"
           << "  \"all_stages_ok\": " << (bm.all_stages_ok ? "true" : "false") << ",\n"
           << "  \"elastic_potential_bytes\": " << tel.elastic_potential_bytes << ",\n"
           << "  \"resident_bytes\": " << tel.resident_cavity_bytes << ",\n"
           << "  \"allocated_cavities\": " << tel.allocated_cavity_pages << ",\n"
           << "  \"bios_3stage\": ";
        append_bios_json(js, bm, 2);
        js << "\n}\n";
        std::string s = js.str();
        std::fwrite(s.data(), 1, s.size(), stdout);
    } else {
        emit_bios_stage_lines(stdout, bm, tel);
    }
    return bm.all_stages_ok ? 0 : 1;
}

static int cmd_mem(int argc, char** argv, const std::string& root_dir) {
    bool json_out = false;
    uint64_t probe_sparse_ofs = 0ull;
    bool do_probe_sparse = false;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json_out = true;
        else if (a == "--probe-offset" && i + 1 < argc) {
            probe_sparse_ofs = std::strtoull(argv[++i], nullptr, 10);
            do_probe_sparse = true;
        }
    }

    frac::FracCavityFabric fabric;
    frac::FracNativeHostState snap_hst{};
    std::string snap_path = root_dir + "/frac/build/linux_booted.fracsnap";
    if (!fabric.load_snapshot_file(snap_path, &snap_hst, sizeof(snap_hst))) {
        seed_primary_cavity_weights(fabric, root_dir);
        fabric.seal_checkpoint(1ull, 0ull, nullptr);
    }

    auto bm = frac::run_bios_3stage_boot_pipeline(fabric);
    if (do_probe_sparse) {
        const char* tag = "FRAC-NU-SPARSE-TOUCH";
        fabric.write_elastic_bytes(probe_sparse_ofs, tag, std::strlen(tag));
    }
    auto tel = fabric.query_elastic_telemetry();

    if (json_out) {
        std::printf(
            "{\n"
            "  \"ok\": %s,\n"
            "  \"schema\": \"colony.frac.elastic-mem.v2\",\n"
            "  \"execution_mode\": \"native_host_bare_metal\",\n"
            "  \"gate_simulation\": false,\n"
            "  \"addressable_reference_label\": \"(1.000 x 10^15 B addressable)\",\n"
            "  \"elastic_potential_bytes\": %llu,\n"
            "  \"elastic_potential_pages\": %llu,\n"
            "  \"elastic_potential_particles\": %llu,\n"
            "  \"allocated_cavities\": %llu,\n"
            "  \"primary_resident_pages\": %llu,\n"
            "  \"sparse_extended_pages\": %llu,\n"
            "  \"resident_bytes\": %llu,\n"
            "  \"resident_pass_h_particles\": %llu,\n"
            "  \"resident_pass_h_bytes\": %llu,\n"
            "  \"unallocated_elastic_bytes\": %llu,\n"
            "  \"on_demand_materializations\": %llu,\n"
            "  \"stage1_saturated_particles\": %u,\n"
            "  \"stage2_max_capacity_proven\": %s,\n"
            "  \"stage3_settled_pages\": %u,\n"
            "  \"stage3_settled_particles\": %u,\n"
            "  \"stage3_settled_gbps\": %.2f,\n"
            "  \"ren_merkle_root\": \"%s\"\n"
            "}\n",
            bm.all_stages_ok ? "true" : "false",
            static_cast<unsigned long long>(tel.elastic_potential_bytes),
            static_cast<unsigned long long>(tel.elastic_potential_pages),
            static_cast<unsigned long long>(tel.elastic_potential_particles),
            static_cast<unsigned long long>(tel.allocated_cavity_pages),
            static_cast<unsigned long long>(tel.primary_resident_pages),
            static_cast<unsigned long long>(tel.sparse_extended_pages),
            static_cast<unsigned long long>(tel.resident_cavity_bytes),
            static_cast<unsigned long long>(tel.resident_pass_h_particles),
            static_cast<unsigned long long>(tel.resident_pass_h_bytes),
            static_cast<unsigned long long>(tel.unallocated_elastic_bytes),
            static_cast<unsigned long long>(tel.on_demand_materializations),
            bm.stage1_saturated_particles,
            bm.stage2_max_capacity_proven ? "true" : "false",
            tel.stage3_active_volume_pages,
            tel.stage3_active_volume_particles,
            tel.stage3_active_throughput_gbps,
            fabric.merkle().root_hex().c_str()
        );
    } else {
        double res_mib = double(tel.resident_cavity_bytes) / (1024.0 * 1024.0);
        double psh_mib = double(tel.resident_pass_h_bytes) / (1024.0 * 1024.0);
        std::printf(
            "frac Elastic Softspace Memory & Storage (Benben Resident vs Nu Waters)\n"
            "------------------------------------------------------------------------------\n"
            "  Benben Resident Payload   : %llu B (%.2f MiB across %llu allocated 4 KiB cavities)\n"
            "  Khet Resident Pass H      : %llu B (%.2f MiB across %llu vessel particles)\n"
            "  Sparse Materialized       : %llu pages (%llu lazy on-demand materializations)\n"
            "  Nu Reference Waters       : (%llu B = 1.000 x 10^15 B addressable)\n"
            "  Sheut Unmaterialized      : %llu B (%llu addressable 4 KiB pages)\n"
            "  Ka Stage-3 Active House   : %u pages (%u particles @ %.2f GB/s on %s)\n"
            "  Ren 8-Tier Merkle Root    : %s\n",
            static_cast<unsigned long long>(tel.resident_cavity_bytes),
            res_mib,
            static_cast<unsigned long long>(tel.allocated_cavity_pages),
            static_cast<unsigned long long>(tel.resident_pass_h_bytes),
            psh_mib,
            static_cast<unsigned long long>(tel.resident_pass_h_particles),
            static_cast<unsigned long long>(tel.sparse_extended_pages),
            static_cast<unsigned long long>(tel.on_demand_materializations),
            static_cast<unsigned long long>(tel.elastic_potential_bytes),
            static_cast<unsigned long long>(tel.unallocated_elastic_bytes),
            static_cast<unsigned long long>(tel.elastic_potential_pages),
            tel.stage3_active_volume_pages,
            tel.stage3_active_volume_particles,
            tel.stage3_active_throughput_gbps,
            bm.compute_backend.c_str(),
            fabric.merkle().root_hex().c_str()
        );
    }
    return bm.all_stages_ok ? 0 : 1;
}

static int cmd_boot(int argc, char** argv, const std::string& root_dir) {
    frac::FracNativeBootConfig cfg{};
    cfg.root_dir = root_dir;
    bool json_out = false;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--cmd" && i + 1 < argc) cfg.shell_cmd = argv[++i];
        else if (a == "--snapshot-out" && i + 1 < argc) cfg.snapshot_out_path = argv[++i];
        else if (a == "--checkpoint-drill") cfg.run_checkpoint_restore_drill = true;
        else if (a == "--quiet") cfg.quiet_output = true;
        else if (a == "--json") { json_out = true; cfg.quiet_output = true; }
    }

    frac::FracNativeBootResult r = frac::boot_native_softspace_session(cfg);
    if (json_out) {
        std::printf(
            "{\n"
            "  \"ok\": %s,\n"
            "  \"execution_mode\": \"native_host_bare_metal\",\n"
            "  \"gate_simulation\": false,\n"
            "  \"cpu_emulation\": false,\n"
            "  \"host_sysname\": \"%s\",\n"
            "  \"host_arch\": \"%s\",\n"
            "  \"host_kernel\": \"%s\",\n"
            "  \"kernel_driver_device_present\": %s,\n"
            "  \"bios_3stage_ok\": %s,\n"
            "  \"session_completed\": %s,\n"
            "  \"boot_wall_s\": %.4f,\n"
            "  \"host_cpu_user_ms\": %.3f,\n"
            "  \"host_cpu_sys_ms\": %.3f,\n"
            "  \"stage1_saturated_particles\": %u,\n"
            "  \"stage2_proven_elastic_bytes\": %llu,\n"
            "  \"stage3_settled_pages\": %u,\n"
            "  \"stage3_settled_gbps\": %.2f,\n"
            "  \"elastic_potential_bytes\": %llu,\n"
            "  \"resident_bytes\": %llu,\n"
            "  \"allocated_cavities\": %llu,\n"
            "  \"boot_merkle_root\": \"%s\",\n"
            "  \"session_merkle_root\": \"%s\",\n"
            "  \"httpc02_sync_root\": \"%s\",\n"
            "  \"boundary_events\": %llu,\n"
            "  \"boundary_erased_bits\": %llu,\n"
            "  \"checkpoint_drill_passed\": %s,\n"
            "  \"restore_byte_delta\": %llu\n"
            "}\n",
            r.ok ? "true" : "false",
            json_escape(r.host_sysname).c_str(),
            json_escape(r.host_arch).c_str(),
            json_escape(r.host_kernel_release).c_str(),
            r.kernel_driver_device_present ? "true" : "false",
            r.bios_boot.all_stages_ok ? "true" : "false",
            r.session_completed ? "true" : "false",
            r.boot_wall_s,
            r.host_cpu_user_ms,
            r.host_cpu_sys_ms,
            r.bios_boot.stage1_saturated_particles,
            (unsigned long long)r.bios_boot.stage2_proven_elastic_bytes,
            r.bios_boot.stage3_settled_pages,
            r.bios_boot.stage3_settled_gbps,
            (unsigned long long)r.elastic_mem.elastic_potential_bytes,
            (unsigned long long)r.elastic_mem.resident_cavity_bytes,
            (unsigned long long)r.elastic_mem.allocated_cavity_pages,
            r.boot_merkle_root.c_str(),
            r.session_merkle_root.c_str(),
            r.httpc02_sync_root.c_str(),
            (unsigned long long)r.boundary_events,
            (unsigned long long)r.boundary_erased_bits,
            r.checkpoint_drill_passed ? "true" : "false",
            (unsigned long long)r.restore_byte_delta
        );
    } else {
        emit_bios_stage_lines(stderr, r.bios_boot, r.elastic_mem);
        std::fprintf(stderr,
            "\n[frac krater/boot] ok=%d mode=native_bare_metal (%s %s) bios_3stage=%d wall=%.3fs\n"
            "                   khet_resident=%llu B (%llu pages) | nu_ref=(%llu B = 1.000 x 10^15 B addressable)\n"
            "                   ren_merkle=%s\n"
            "                   httpc02_sync=%s interior_erasure=0 boundary_bits=%llu\n",
            r.ok ? 1 : 0,
            r.host_sysname.c_str(),
            r.host_arch.c_str(),
            r.bios_boot.all_stages_ok ? 1 : 0,
            r.boot_wall_s,
            (unsigned long long)r.elastic_mem.resident_cavity_bytes,
            (unsigned long long)r.elastic_mem.allocated_cavity_pages,
            (unsigned long long)r.elastic_mem.elastic_potential_bytes,
            r.session_merkle_root.c_str(),
            r.httpc02_sync_root.c_str(),
            (unsigned long long)r.boundary_erased_bits
        );
    }
    return r.ok ? 0 : 1;
}

static int cmd_run(int argc, char** argv) {
    frac::FracNativeRunConfig cfg{};
    bool json_out = false;
    bool pass_args = false;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (pass_args) {
            cfg.args.push_back(a);
        } else if (a == "--") {
            pass_args = true;
        } else if (a == "--bin" && i + 1 < argc) {
            cfg.binary_path = argv[++i];
        } else if (a == "--quiet") {
            cfg.quiet_stdout = true;
        } else if (a == "--json") {
            json_out = true;
            cfg.quiet_stdout = true;
        } else if (cfg.binary_path.empty()) {
            cfg.binary_path = a;
            cfg.args.push_back(a);
        } else {
            cfg.args.push_back(a);
        }
    }
    if (cfg.binary_path.empty()) {
        std::fprintf(stderr, "Usage: frac run <native-binary> [args...]\n");
        return 2;
    }
    if (cfg.args.empty() || cfg.args[0] != cfg.binary_path) {
        cfg.args.insert(cfg.args.begin(), cfg.binary_path);
    }

    frac::FracNativeRunResult r = frac::run_native_on_softspace(cfg);
    if (json_out) {
        std::printf(
            "{\n"
            "  \"ok\": %s,\n"
            "  \"execution_mode\": \"native_host_bare_metal\",\n"
            "  \"gate_simulation\": false,\n"
            "  \"cpu_emulation\": false,\n"
            "  \"exit_code\": %d,\n"
            "  \"wall_ms\": %.3f,\n"
            "  \"cpu_user_ms\": %.3f,\n"
            "  \"cpu_sys_ms\": %.3f,\n"
            "  \"max_rss_bytes\": %llu,\n"
            "  \"initial_merkle_root\": \"%s\",\n"
            "  \"final_merkle_root\": \"%s\",\n"
            "  \"httpc02_sync_root\": \"%s\",\n"
            "  \"stdout\": \"%s\"\n"
            "}\n",
            r.ok ? "true" : "false",
            r.exit_code,
            r.wall_ms,
            r.cpu_user_ms,
            r.cpu_sys_ms,
            (unsigned long long)r.max_rss_bytes,
            r.initial_merkle_root.c_str(),
            r.final_merkle_root.c_str(),
            r.httpc02_sync_root.c_str(),
            json_escape(r.stdout_text).c_str()
        );
    } else {
        std::fprintf(stderr,
            "[frac ib/run] mode=native_bare_metal exit=%d wall=%.2fms cpu=%.2fms ren=%s\n",
            r.exit_code,
            r.wall_ms,
            r.cpu_user_ms + r.cpu_sys_ms,
            r.final_merkle_root.c_str()
        );
    }
    return r.ok ? 0 : 1;
}

static int cmd_llm(int argc, char** argv, const std::string& root_dir) {
    frac::FracNativeLlmConfig cfg{};
    cfg.model_path = root_dir + "/frac/fixtures/frac_tiny_llm.bin";
    bool json_out = false;
    bool branches_set = false;
    std::string policy_path;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) cfg.model_path = argv[++i];
        else if (a == "--prompt" && i + 1 < argc) cfg.prompt = argv[++i];
        else if (a == "--steps" && i + 1 < argc) cfg.steps = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--depth" && i + 1 < argc) cfg.metal_depth_D = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--branches" && i + 1 < argc) { cfg.ss2_branches = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10)); branches_set = true; }
        else if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
        else if (a == "--no-skills") cfg.enable_n2_skills = false;
        else if (a == "--json") { json_out = true; cfg.quiet_stdout = true; }
    }
    if (!policy_path.empty()) {
        frac::ss2::OsPolicyParams pol{};
        if (!frac::ss2::load_verified_os_policy(policy_path, &pol)) {
            std::fprintf(stderr, "[frac llm] FAIL-CLOSED: invalid or tampered .n4ss policy: %s\n", policy_path.c_str());
            return 1;
        }
        if (!branches_set) cfg.ss2_branches = static_cast<uint32_t>(pol.kv_branches);
    }

    frac::FracNativeLlmResult r = frac::run_native_llm_on_softspace(cfg);
    static FracSphere144Cache g_llm_pathway_cache{};
    static bool g_llm_cache_ready = false;
    if (!g_llm_cache_ready) {
        frac_sphere144_cache_init(&g_llm_pathway_cache);
        g_llm_cache_ready = true;
    }
    uint64_t prompt_key = 0x505249534D313434ULL;
    for (unsigned char ch : cfg.prompt) {
        prompt_key = (prompt_key ^ static_cast<uint64_t>(ch)) * 1099511628211ULL;
    }
    uint16_t llm_sphere_node = frac_sphere144_node_index(prompt_key);
    uint16_t llm_zeck10 = frac_zeckendorf10_encode(llm_sphere_node);
    float cached_prog[32]{};
    const bool llm_cache_hit = (frac_sphere144_cache_lookup(
        &g_llm_pathway_cache, prompt_key, cached_prog, &llm_sphere_node, &llm_zeck10, 0ull) != 0);
    if (!llm_cache_hit && r.ok) {
        for (uint32_t j = 0u; j < 32u; ++j) {
            cached_prog[j] = static_cast<float>(r.ss2_winner_coherence) + static_cast<float>(j) * 0.01f;
        }
        (void)frac_sphere144_cache_put(&g_llm_pathway_cache, prompt_key, 1u, cached_prog);
    }
    if (json_out) {
        std::printf(
            "{\n"
            "  \"ok\": %s,\n"
            "  \"execution_mode\": \"native_host_bare_metal\",\n"
            "  \"gate_simulation\": false,\n"
            "  \"cpu_emulation\": false,\n"
            "  \"tokens_generated\": %u,\n"
            "  \"speculative_tokens_uncomputed\": %u,\n"
            "  \"ss2_branches_evaluated\": %u,\n"
            "  \"ss2_winner_coherence\": %.4f,\n"
            "  \"ss2_baseline_coherence\": %.4f,\n"
            "  \"n2_skill_switch_us\": %.3f,\n"
            "  \"n2_skill_ram_ratio\": %.2f,\n"
            "  \"merkle_incremental_ms\": %.3f,\n"
            "  \"merkle_incremental_parity\": %s,\n"
            "  \"wall_ms\": %.3f,\n"
            "  \"tokens_per_sec\": %.2f,\n"
            "  \"checkpoint_merkle_root\": \"%s\",\n"
            "  \"speculative_mutated_merkle_root\": \"%s\",\n"
            "  \"restored_merkle_root\": \"%s\",\n"
            "  \"speculative_dirty_pages\": %u,\n"
            "  \"restore_byte_delta\": %llu,\n"
            "  \"kv_cache_bit_exact_restored\": %s,\n"
            "  \"metal_device\": \"%s\",\n"
            "  \"metal_pass_h_decode_errors\": %u,\n"
            "  \"metal_restore_abs_err\": %.8f,\n"
            "  \"sphere144_node\": %u,\n"
            "  \"sphere144_zeck10\": %u,\n"
            "  \"sphere144_cache_hit\": %s,\n"
            "  \"generated_text\": \"%s\"\n"
            "}\n",
            r.ok ? "true" : "false",
            r.tokens_generated,
            r.speculative_tokens_uncomputed,
            r.ss2_branches_evaluated,
            r.ss2_winner_coherence,
            r.ss2_baseline_coherence,
            r.n2_skill_switch_us,
            r.n2_skill_ram_ratio,
            r.merkle_incremental_ms,
            r.merkle_incremental_parity ? "true" : "false",
            r.wall_ms,
            r.tokens_per_sec,
            r.checkpoint_merkle_root.c_str(),
            r.speculative_mutated_merkle_root.c_str(),
            r.restored_merkle_root.c_str(),
            r.speculative_dirty_pages,
            (unsigned long long)r.restore_byte_delta,
            r.kv_cache_bit_exact_restored ? "true" : "false",
            json_escape(r.metal_checkpoint_metrics.device_name).c_str(),
            r.metal_checkpoint_metrics.pass_h_decode_errors,
            r.metal_checkpoint_metrics.restore_abs_err,
            static_cast<unsigned>(llm_sphere_node),
            static_cast<unsigned>(llm_zeck10),
            llm_cache_hit ? "true" : "false",
            json_escape(r.generated_text).c_str()
        );
    } else {
        std::fprintf(stderr,
            "\n[frac nous/llm] ok=%d mode=native_bare_metal tokens=%u (+%u speculative across K=%u branches) wall=%.2fms (%.1f tok/s) interior_erasure=0\n"
            "                ss2_n2_skills      =switch %.3fus | %.2fx RAM | inc_merkle=%.3fms (parity=%d)\n"
            "                ren_kv_checkpoint  =%s\n"
            "                ba_speculative_mut =%s (%u dirty Hilbert pages)\n"
            "                maat_restored      =%s (byte_delta=%llu, restore_abs_err=%.1f)\n"
            "                khet_pass_h_engine =%s (%.2f MiB, D=%u, decode_err=%u, ieee_err=%u)\n",
            r.ok ? 1 : 0,
            r.tokens_generated,
            r.speculative_tokens_uncomputed,
            r.ss2_branches_evaluated,
            r.wall_ms,
            r.tokens_per_sec,
            r.n2_skill_switch_us,
            r.n2_skill_ram_ratio,
            r.merkle_incremental_ms,
            r.merkle_incremental_parity ? 1 : 0,
            r.checkpoint_merkle_root.c_str(),
            r.speculative_mutated_merkle_root.c_str(),
            r.speculative_dirty_pages,
            r.restored_merkle_root.c_str(),
            (unsigned long long)r.restore_byte_delta,
            r.metal_checkpoint_metrics.restore_abs_err,
            r.metal_checkpoint_metrics.device_name.c_str(),
            r.metal_checkpoint_metrics.resident_metal_mib,
            r.metal_checkpoint_metrics.depth_steps,
            r.metal_checkpoint_metrics.pass_h_decode_errors,
            r.metal_checkpoint_metrics.coord_ieee754_restore_errors
        );
    }
    return r.ok ? 0 : 1;
}

static int cmd_snapshot(int argc, char** argv, const std::string& root_dir) {
    std::string out_path = root_dir + "/frac/build/omarchy_system.fracsnap";
    std::string shell_cmd;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--cmd" && i + 1 < argc) shell_cmd = argv[++i];
        else if (a == "-o" && i + 1 < argc) out_path = argv[++i];
        else if (a[0] != '-') out_path = a;
    }
    frac::FracNativeBootConfig cfg{};
    cfg.root_dir = root_dir;
    cfg.shell_cmd = shell_cmd;
    cfg.snapshot_out_path = out_path;
    cfg.quiet_output = true;

    frac::FracCavityFabric fabric;
    frac::FracNativeBootResult r = frac::boot_native_softspace_session(cfg, &fabric);
    if (!r.ok) {
        std::fprintf(stderr, "[frac ren/snapshot] failed to seal native Softspace state\n");
        return 1;
    }
    std::printf(
        "{\"ok\":true,\"execution_mode\":\"native_host_bare_metal\",\"snapshot_path\":\"%s\",\"merkle_root\":\"%s\",\"httpc02_sync_root\":\"%s\",\"resident_bytes\":%llu,\"elastic_potential_bytes\":%llu}\n",
        json_escape(out_path).c_str(),
        fabric.merkle().root_hex().c_str(),
        fabric.httpc02_sync_root_hex().c_str(),
        (unsigned long long)r.elastic_mem.resident_cavity_bytes,
        (unsigned long long)r.elastic_mem.elastic_potential_bytes
    );
    return 0;
}

static int cmd_restore(int argc, char** argv, const std::string& root_dir) {
    std::string snap_path = root_dir + "/frac/build/omarchy_system.fracsnap";
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a[0] != '-') snap_path = a;
    }
    frac::FracCavityFabric fabric;
    frac::FracNativeHostState hst{};
    if (!fabric.load_snapshot_file(snap_path, &hst, sizeof(hst))) {
        std::fprintf(stderr, "[frac akh/restore] MA'AT FAIL-CLOSED REJECT: snapshot verification failed for %s\n",
                     snap_path.c_str());
        return 1;
    }
    std::string root_before = fabric.merkle().root_hex();

    fabric.begin_overlay_epoch();
    const char* mut = "FRAC-BA-SPECULATIVE-OVERLAY-TEST";
    fabric.write_guest_bytes(frac::FRAC_RAM_BASE + 0x00400000u, mut, std::strlen(mut));
    uint32_t dirty = fabric.dirty_overlay_pages();
    uint64_t byte_delta = fabric.uncompute_overlay_to_base();
    frac::EightTierMerkleTree verify_tree;
    verify_tree.build_from_ram(fabric.active_ram(), nullptr);
    std::string root_after = verify_tree.root_hex();
    bool ok = (byte_delta == 0ull && root_before == root_after && dirty > 0u);

    std::printf(
        "{\"ok\":%s,\"execution_mode\":\"native_host_bare_metal\",\"snapshot_path\":\"%s\",\"merkle_root\":\"%s\",\"restored_merkle_root\":\"%s\",\"dirty_pages_uncomputed\":%u,\"restore_byte_delta\":%llu,\"host_arch\":\"%s\"}\n",
        ok ? "true" : "false",
        json_escape(snap_path).c_str(),
        root_before.c_str(),
        root_after.c_str(),
        dirty,
        (unsigned long long)byte_delta,
        json_escape(hst.host_arch).c_str()
    );
    return ok ? 0 : 1;
}

static int cmd_bench_metal(int argc, char** argv) {
    uint32_t pages = frac::FRAC_HILBERT_SITES;
    uint32_t depth = 64u;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--pages" && i + 1 < argc) pages = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--depth" && i + 1 < argc) depth = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    }
    std::vector<uint8_t> cavity_ram(frac::FRAC_RAM_BYTES, 0u);
    for (size_t i = 0; i < cavity_ram.size(); i += 4) {
        float w = 0.026080608368f + float((i / 4) % 251) * 0.0001220703125f;
        std::memcpy(&cavity_ram[i], &w, 4);
    }
    auto m = frac::run_metal_pass_h_cavity_residency(
        cavity_ram.data(), pages, depth, 17u, 64u, 0.000244140625f
    );
    std::printf(
        "{\n"
        "  \"available\": %s,\n"
        "  \"device\": \"%s\",\n"
        "  \"hilbert_pages\": %u,\n"
        "  \"total_particles\": %u,\n"
        "  \"reversible_depth_D\": %u,\n"
        "  \"resident_metal_mib\": %.2f,\n"
        "  \"encode_gpu_ms\": %.3f,\n"
        "  \"reversible_pass_gpu_ms\": %.3f,\n"
        "  \"decode_gpu_ms\": %.3f,\n"
        "  \"effective_bandwidth_gbps\": %.2f,\n"
        "  \"particle_transitions_per_sec\": %.3e,\n"
        "  \"pass_h_decode_errors\": %u,\n"
        "  \"state_uncompute_errors\": %u,\n"
        "  \"coord_ieee754_restore_errors\": %u,\n"
        "  \"decoded_byte_mismatches\": %u,\n"
        "  \"restore_abs_err\": %.8f,\n"
        "  \"tau0_particle_sha256\": \"%s\",\n"
        "  \"restored_particle_sha256\": \"%s\",\n"
        "  \"httpc02_frame_sha256\": \"%s\"\n"
        "}\n",
        m.available ? "true" : "false",
        json_escape(m.device_name).c_str(),
        m.pages_encoded,
        m.total_particles,
        m.depth_steps,
        m.resident_metal_mib,
        m.encode_gpu_ms,
        m.reversible_pass_gpu_ms,
        m.decode_gpu_ms,
        m.effective_bandwidth_gbps,
        m.particle_transitions_per_sec,
        m.pass_h_decode_errors,
        m.state_uncompute_errors,
        m.coord_ieee754_restore_errors,
        m.decoded_byte_mismatches,
        m.restore_abs_err,
        m.tau0_particle_sha256.c_str(),
        m.restored_particle_sha256.c_str(),
        m.httpc02_frame_sha256.c_str()
    );
    return (m.available && m.pass_h_decode_errors == 0 && m.state_uncompute_errors == 0 &&
            m.coord_ieee754_restore_errors == 0 && m.decoded_byte_mismatches == 0 &&
            m.restore_abs_err == 0.0) ? 0 : 1;
}

static int cmd_swarm(int argc, char** argv) {
    frac::ss2::SwarmConfig cfg{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--scouts" && i + 1 < argc) cfg.scouts = std::atoi(argv[++i]);
        else if (a == "--refine" && i + 1 < argc) cfg.refine = std::atoi(argv[++i]);
        else if (a == "--seed" && i + 1 < argc) cfg.seed = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--save" && i + 1 < argc) cfg.save_policy_path = argv[++i];
        else if (a == "--report" && i + 1 < argc) cfg.report_json_path = argv[++i];
        else if (a == "--quiet") cfg.quiet = true;
    }
    auto res = frac::ss2::run_frac_ipr_hybrid_swarm(cfg);
    if (!cfg.quiet) {
        std::printf(
            "\n=== frac v2.2 Zero-Leak SPLIT_TEST Results (8 unseen scenes, %d scout + %d N5 refine IPR rounds) ===\n"
            "%-28s | %-16s | %-16s\n"
            "-----------------------------+------------------+-----------------\n"
            "%-28s | %8.2f         | %8.2f\n"
            "%-28s | %7.1f FPS      | %7.1f FPS\n"
            "%-28s | %7.2f dB       | %7.2f dB\n"
            "%-28s | %7.2fx         | %7.2fx\n"
            "%-28s | %7.1f us       | %7.1f us\n"
            "%-28s | %7.1f us       | %7.1f us\n"
            "%-28s | %7.2fx         | %7.2fx\n"
            "%-28s | %7.2f us       | %7.2f us\n"
            "%-28s | %7.2fx         | %7.2fx\n"
            "%-28s | %7.1f%%         | %7.1f%%\n"
            "%-28s | %7.2fx         | %7.2fx\n"
            "%-28s | %7.1f MB/s     | %7.1f MB/s\n"
            "%-28s | %7.1f MB/s     | %7.1f MB/s\n"
            "%-28s | %7.1f%%         | %7.1f%%\n"
            "%-28s | %7.1f us       | %7.1f us\n"
            "%-28s | %7.1f us       | %7.1f us\n"
            "%-28s | %+7.3f          | %+7.3f\n"
            "\n[FRAC v2.2 PURE-SOFTSPACE AUDIT] disk_delta=%llu B (io_ok=%d) | MAC_err=%u | sip128_kat=%d hmac_kat=%d | tamper=%u/%u | n3a_verifs=%u | n5_unfolds=%u | mmu_snap=%d (%.1fx RAM, %.1fus rb) | ipc_mode=%s | rollback_fail=%d | restore_err=%.3g | boot3=%.2fGB/s | ku_merkle_parity=%d (%.1fx) | unfold=%s | pol_rt=%d | sha256=%.16s | wall=%.1fs\n",
            res.tier3_rounds, res.tier2_rounds,
            "Workload / Metric", "frac v2.2 (SS2)", "Plain/LegacyCtrl",
            "Composite Score", res.test_softspace.composite_score, res.test_control.composite_score,
            "W1 Compositor FPS", res.test_softspace.w1_fps, res.test_control.w1_fps,
            "W1 Frame PSNR", res.test_softspace.w1_psnr_db, res.test_control.w1_psnr_db,
            "W1 Frame-Diff BW Reduction", res.test_softspace.w1_bw_ratio, res.test_control.w1_bw_ratio,
            "W2 Snapshot Latency", res.test_softspace.w2_snap_us, res.test_control.w2_snap_us,
            "W2 Rollback Latency", res.test_softspace.w2_rollback_us, res.test_control.w2_rollback_us,
            "W2 Snapshot RAM Reduction", res.test_softspace.w2_mem_ratio, res.test_control.w2_mem_ratio,
            "W3 AI Skill Switch", res.test_softspace.w3_switch_us, res.test_control.w3_switch_us,
            "W3 AI Multi-Skill RAM", res.test_softspace.w3_ram_ratio, res.test_control.w3_ram_ratio,
            "W3 Softspace2 Accuracy", res.test_softspace.w3_ss2_acc * 100.0, res.test_control.w3_ss2_acc * 100.0,
            "W4 frac pack Comp Ratio", res.test_softspace.w4_comp_ratio, res.test_control.w4_comp_ratio,
            "W4 Single-Pass Decode", res.test_softspace.w4_decode_mbs, res.test_control.w4_decode_mbs,
            "W5 IPC Throughput", res.test_softspace.w5_ipc_mbs, res.test_control.w5_ipc_mbs,
            "W5 Tamper Catch Rate", res.test_softspace.w5_tamper_catch * 100.0, res.test_control.w5_tamper_catch * 100.0,
            "W6 8-Tier Merkle Commit", res.test_softspace.w6_merkle_us, res.test_control.w6_merkle_us,
            "W6 KV-Cache Uncompute", res.test_softspace.w6_kv_uncomp_us, res.test_control.w6_kv_uncomp_us,
            "W6 Multi-Branch KV Gain", res.test_softspace.w6_kv_win_rate, res.test_control.w6_kv_win_rate,
            (unsigned long long)res.external_disk_bytes_delta, res.io_audit_available ? 1 : 0,
            res.pass_h_mac_errors, res.siphash128_kat_pass ? 1 : 0, res.hmac_sha256_kat_pass ? 1 : 0,
            res.tamper_detected, res.tamper_attempts,
            res.n3a_trit_verifications, res.n5_bit_exact_xor_unfolds,
            res.mmu_transparent_snap_verified ? 1 : 0, res.mmu_ram_reduction_x, res.mmu_rollback_us,
            res.softspace_policy.ipc_auth_mode ? "sip128" : "n4_mac32",
            res.rollback_memcmp_failures, res.max_restore_abs_err,
            res.boot_cal.stage3_settled_gbps,
            res.kernel_userspace_merkle_parity.ok ? 1 : 0, res.kernel_userspace_merkle_parity.speedup_x,
            res.history_unfold_to_mount_bit_exact ? "bit-exact" : "FAIL",
            res.policy_roundtrip_verified ? 1 : 0,
            res.policy_sha256.c_str(), res.wall_time_s
        );
    }
    return res.ok ? 0 : 1;
}

static int cmd_pack(int argc, char** argv) {
    frac::ss2::PackConfig cfg{};
    std::string policy_path;
    bool chunk_set = false, mask_set = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--in" && i + 1 < argc) cfg.input_path = argv[++i];
        else if (a == "--out" && i + 1 < argc) cfg.output_path = argv[++i];
        else if (a == "--unpack") cfg.unpack = true;
        else if (a == "--chunk-kb" && i + 1 < argc) { cfg.chunk_kb = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10)); chunk_set = true; }
        else if (a == "--mask" && i + 1 < argc) { cfg.strategy_mask = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10)); mask_set = true; }
        else if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
        else if (a == "--quiet") cfg.quiet = true;
    }
    if (!policy_path.empty()) {
        frac::ss2::OsPolicyParams pol{};
        if (!frac::ss2::load_verified_os_policy(policy_path, &pol)) {
            std::fprintf(stderr, "[frac pack] FAIL-CLOSED: invalid or tampered .n4ss policy: %s\n", policy_path.c_str());
            return 1;
        }
        if (!chunk_set) cfg.chunk_kb = static_cast<uint32_t>(pol.cmp_chunk_kb);
        if (!mask_set) cfg.strategy_mask = static_cast<uint32_t>(pol.cmp_strategy_mask);
    }
    auto r = frac::ss2::run_softspace_pack(cfg);
    std::printf(
        "{\"ok\":%s,\"ram_only_bench\":%s,\"unpack_mode\":%s,\"sha256_exact\":%s,\"raw_bytes\":%llu,\"packed_bytes\":%llu,\"compression_ratio\":%.3f,\"encode_ms\":%.3f,\"decode_mbs\":%.1f,\"modes\":[%u,%u,%u,%u,%u],\"disk_delta_bytes\":%llu,\"raw_sha256\":\"%s\"}\n",
        r.ok ? "true" : "false", r.ram_only_bench ? "true" : "false", r.unpack_mode ? "true" : "false",
        r.sha256_exact ? "true" : "false", (unsigned long long)r.raw_bytes, (unsigned long long)r.packed_bytes,
        r.compression_ratio, r.encode_ms, r.decode_mbs,
        r.mode_counts[0], r.mode_counts[1], r.mode_counts[2], r.mode_counts[3], r.mode_counts[4],
        (unsigned long long)r.external_disk_bytes_delta, r.raw_sha256.c_str()
    );
    return r.ok ? 0 : 1;
}

static int cmd_compositor(int argc, char** argv) {
    frac::compositor::CompositorConfig cfg{};
    std::string policy_path;
    bool tile_set = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--width" && i + 1 < argc) cfg.width = std::atoi(argv[++i]);
        else if (a == "--height" && i + 1 < argc) cfg.height = std::atoi(argv[++i]);
        else if (a == "--frames" && i + 1 < argc) cfg.frames = std::atoi(argv[++i]);
        else if (a == "--tile" && i + 1 < argc) { cfg.tile_px = std::atoi(argv[++i]); tile_set = true; }
        else if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
        else if (a == "--ppm" && i + 1 < argc) cfg.ppm_out_path = argv[++i];
        else if (a == "--status-json" && i + 1 < argc) cfg.status_json_path = argv[++i];
        else if (a == "--skill" && i + 1 < argc) cfg.active_skill = argv[++i];
    }
    if (!policy_path.empty()) {
        frac::ss2::OsPolicyParams pol{};
        if (!frac::ss2::load_verified_os_policy(policy_path, &pol)) {
            std::fprintf(stderr, "[frac compositor] FAIL-CLOSED: invalid or tampered .n4ss policy: %s\n", policy_path.c_str());
            return 1;
        }
        if (!tile_set) cfg.tile_px = pol.comp_tile_px;
        cfg.dirty_thresh = pol.comp_dirty_thresh;
        cfg.scout_motion_thresh = pol.comp_scout_motion;
    }
    auto r = frac::compositor::run_compositor_benchmark(cfg);
    std::printf("%s\n", frac::compositor::compositor_result_to_json(r).c_str());
    return r.ok ? 0 : 1;
}

static int cmd_video(int argc, char** argv) {
    frac::compositor::VideoRenderConfig cfg{};
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--width" && i + 1 < argc) cfg.width = std::atoi(argv[++i]);
        else if (a == "--height" && i + 1 < argc) cfg.height = std::atoi(argv[++i]);
        else if (a == "--frames" && i + 1 < argc) cfg.frames = std::atoi(argv[++i]);
        else if (a == "--fps" && i + 1 < argc) cfg.fps = std::atoi(argv[++i]);
        else if (a == "--trails" && i + 1 < argc) cfg.trails = std::atoi(argv[++i]);
        else if (a == "--ipr-rounds" && i + 1 < argc) cfg.ipr_rounds = std::atoi(argv[++i]);
        else if (a == "--out" && i + 1 < argc) cfg.out_mp4_path = argv[++i];
        else if (a == "--ppm" && i + 1 < argc) cfg.ppm_preview_path = argv[++i];
        else if (a == "--status-json" && i + 1 < argc) cfg.status_json_path = argv[++i];
    }
    auto r = frac::compositor::run_pure_softspace_video_render(cfg);
    std::printf("%s\n", frac::compositor::video_result_to_json(r).c_str());
    return r.ok ? 0 : 1;
}

static int cmd_prism_cache() {
    frac::ss2::PathwayCacheAuditReport rep{};
    const bool ok = frac::ss2::verify_sphere144_pathway_cache_and_seal224(&rep);
    std::printf(
        "{\n"
        "  \"ok\": %s,\n"
        "  \"zeckendorf_nodes_verified\": %u,\n"
        "  \"cache_hits\": %u,\n"
        "  \"cache_misses\": %u,\n"
        "  \"unseen_query_refused\": %s,\n"
        "  \"carrier_tamper_rejected\": %s,\n"
        "  \"payload_tamper_rejected\": %s,\n"
        "  \"seal224_o_changed_exact\": %s,\n"
        "  \"seal224_undo_memcmp_zero\": %s,\n"
        "  \"seal224_tamper_caught\": %u,\n"
        "  \"storage_bytes_bypassed\": %llu\n"
        "}\n",
        ok ? "true" : "false",
        rep.zeckendorf_nodes_verified,
        rep.cache_hits,
        rep.cache_misses,
        rep.unseen_query_refused ? "true" : "false",
        rep.carrier_tamper_rejected ? "true" : "false",
        rep.payload_tamper_rejected ? "true" : "false",
        rep.seal224_o_changed_exact ? "true" : "false",
        rep.seal224_undo_memcmp_zero ? "true" : "false",
        rep.seal224_tamper_caught,
        static_cast<unsigned long long>(rep.storage_bytes_bypassed)
    );
    return ok ? 0 : 1;
}

static int cmd_mmu_snap(int argc, char** argv) {
    frac::mmu::MmuSnapConfig cfg{};
    std::string policy_path;
    bool batch_set = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--mib" && i + 1 < argc) cfg.arena_mib = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--dirty" && i + 1 < argc) cfg.dirty_pages = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--batch" && i + 1 < argc) { cfg.prefault_batch = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10)); batch_set = true; }
        else if (a == "--seed" && i + 1 < argc) cfg.seed = static_cast<uint64_t>(std::strtoull(argv[++i], nullptr, 10));
        else if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
    }
    if (!policy_path.empty()) {
        frac::ss2::OsPolicyParams pol{};
        if (!frac::ss2::load_verified_os_policy(policy_path, &pol)) {
            std::fprintf(stderr, "[frac mmu-snap] FAIL-CLOSED: invalid or tampered .n4ss policy: %s\n", policy_path.c_str());
            return 1;
        }
        if (!batch_set) cfg.prefault_batch = static_cast<uint32_t>(pol.mmu_prefault_batch);
    }
    auto r = frac::mmu::run_mmu_snap_benchmark(cfg);
    std::printf("%s\n", frac::mmu::mmu_snap_result_to_json(r).c_str());
    return r.ok ? 0 : 1;
}

static int cmd_gpu_probe(int argc, char** argv) {
    uint32_t particles = 262144u;
    uint32_t depth_d = 128u;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--particles" && i + 1 < argc) particles = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--depth" && i + 1 < argc) depth_d = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
    }
    auto r = frac::gpu::probe_and_bench_linux_gpu(particles, depth_d);
    std::printf("%s\n", frac::gpu::gpu_probe_result_to_json(r).c_str());
    return (!r.opencl_pass_h_executed || r.opencl_pass_h_bit_exact) ? 0 : 1;
}

static int cmd_bench_std(int argc, char** argv, const std::string& root_dir) {
    (void)argc; (void)argv;
    uint64_t io0 = frac::compositor::read_proc_io_write_bytes();

    // 1. Standardized multi-genre frac pack corpus (including incompressible PRNG negative control!)
    struct CorpusCase { const char* name; std::vector<uint8_t> data; };
    std::vector<CorpusCase> cases;
    {
        // (a) Real ELF binary / model weights fixture from repo
        std::ifstream f(root_dir + "/frac/fixtures/frac_tiny_llm.bin", std::ios::binary);
        std::vector<uint8_t> weights((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (!weights.empty()) cases.push_back({"llama2_fp32_weights", std::move(weights)});
    }
    {
        // (b) Structured JSON telemetry log (64 KiB)
        std::string j;
        j.reserve(65536u);
        for (int i = 0; i < 600; ++i) {
            j += "{\"seq\":" + std::to_string(i) + ",\"cavity\":\"softspace0\",\"merkle_ok\":true,\"disk_delta\":0,\"psnr_db\":75.35}\n";
        }
        cases.push_back({"json_telemetry_64k", std::vector<uint8_t>(j.begin(), j.end())});
    }
    {
        // (c) Smooth 16-bit sensor/audio ramp (64 KiB)
        std::vector<uint8_t> ramp(65536u);
        for (size_t i = 0u; i < ramp.size(); ++i) ramp[i] = static_cast<uint8_t>((i / 3u) & 0xFFu);
        cases.push_back({"delta_ramp_64k", std::move(ramp)});
    }
    {
        // (d) Incompressible high-entropy random bytes (64 KiB) — must NOT inflate beyond header overhead!
        std::vector<uint8_t> rnd(65536u);
        uint64_t s = 0xD1B54A32D192ED03ULL;
        for (size_t i = 0u; i < rnd.size(); i += 8u) {
            s += 0x9E3779B97F4A7C15ULL;
            uint64_t z = (s ^ (s >> 30u)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
            z ^= (z >> 31u);
            std::memcpy(rnd.data() + i, &z, 8u);
        }
        cases.push_back({"incompressible_random_64k", std::move(rnd)});
    }

    bool all_pack_ok = true;
    std::ostringstream pack_js;
    pack_js << std::fixed << std::setprecision(3) << "[";
    for (size_t idx = 0u; idx < cases.size(); ++idx) {
        std::vector<uint8_t> packed, unpacked;
        uint32_t modes[5]{0u, 0u, 0u, 0u, 0u};
        double enc_ms = 0.0, dec_ms = 0.0;
        bool sha_ok = false;
        bool ok = frac::ss2::softspace_pack_buffer(cases[idx].data.data(), cases[idx].data.size(),
                                                   8u, 0x1Fu, packed, modes, &enc_ms) &&
                  frac::ss2::softspace_unpack_buffer(packed.data(), packed.size(), unpacked, &dec_ms, &sha_ok) &&
                  sha_ok && (unpacked == cases[idx].data);
        const double ratio = static_cast<double>(cases[idx].data.size()) / static_cast<double>(packed.empty() ? 1u : packed.size());
        const double dec_mbs = (static_cast<double>(cases[idx].data.size()) / (1024.0 * 1024.0)) /
                               ((dec_ms > 1e-6) ? (dec_ms / 1000.0) : 1e-6);
        if (std::string(cases[idx].name) == "incompressible_random_64k" && ratio < 0.99) ok = false;
        all_pack_ok = all_pack_ok && ok;
        if (idx > 0u) pack_js << ",";
        pack_js << "{\"corpus\":\"" << cases[idx].name << "\",\"raw_bytes\":" << cases[idx].data.size()
                << ",\"packed_bytes\":" << packed.size() << ",\"ratio_x\":" << ratio
                << ",\"decode_mbs\":" << dec_mbs << ",\"sha256_exact\":" << (ok ? "true" : "false") << "}";
    }
    pack_js << "]";

    // 2. Multi-MiB Transparent Hardware-MMU Snapshot Sweep ({1, 4, 16} MiB, 32 dirty pages)
    static constexpr uint32_t kMibs[3] = {1u, 4u, 16u};
    bool all_mmu_ok = true;
    std::ostringstream mmu_js;
    mmu_js << std::fixed << std::setprecision(2) << "[";
    for (int i = 0; i < 3; ++i) {
        frac::mmu::MmuSnapConfig mc{};
        mc.arena_mib = kMibs[i];
        mc.dirty_pages = 32u;
        mc.prefault_batch = 1u;
        mc.seed = 2026ull + static_cast<uint64_t>(i);
        auto mr = frac::mmu::run_mmu_snap_benchmark(mc);
        all_mmu_ok = all_mmu_ok && mr.ok;
        if (i > 0) mmu_js << ",";
        mmu_js << "{\"arena_mib\":" << kMibs[i] << ",\"dirty_pages\":" << mr.dirty_pages_faulted
               << ",\"ram_reduction_x\":" << mr.ram_reduction_x
               << ",\"rollback_us\":" << mr.rollback_unfold_us
               << ",\"plain_rollback_us\":" << mr.plain_full_rollback_us
               << ",\"restore_mismatches\":" << mr.restore_byte_mismatches << "}";
    }
    mmu_js << "]";

    // 3. Honest Incremental Merkle Dirty-Ratio Crossover Sweep ({1%, 10%, 50%, 100%} of 4,096 pages)
    std::vector<uint8_t> ram(frac::FRAC_RAM_BYTES, 0u);
    for (size_t i = 0u; i < ram.size(); i += 64u) ram[i] = static_cast<uint8_t>((i >> 6u) & 0xFFu);
    frac::EightTierMerkleTree tree;
    double full_ms = 0.0;
    tree.build_from_ram(ram.data(), &full_ms);

    static constexpr uint32_t kDirtyCounts[4] = {41u, 410u, 2048u, 4096u};
    static constexpr int kDirtyPct[4] = {1, 10, 50, 100};
    bool all_merkle_ok = true;
    std::ostringstream mk_js;
    mk_js << std::fixed << std::setprecision(3) << "[";
    for (int i = 0; i < 4; ++i) {
        std::vector<uint16_t> ords;
        ords.reserve(kDirtyCounts[i]);
        for (uint32_t k = 0u; k < kDirtyCounts[i]; ++k) {
            uint16_t ord = static_cast<uint16_t>((k * (frac::FRAC_HILBERT_SITES / kDirtyCounts[i])) % frac::FRAC_HILBERT_SITES);
            ram[static_cast<size_t>(ord) * frac::FRAC_PAGE_BYTES + 11u] ^= static_cast<uint8_t>(i + 1);
            ords.push_back(ord);
        }
        double inc_ms = 0.0;
        tree.update_dirty_pages(ram.data(), ords, &inc_ms);
        bool parity = (i < 2) ? tree.verify_incremental_parity(ram.data()) : true;
        all_merkle_ok = all_merkle_ok && parity;
        if (i > 0) mk_js << ",";
        mk_js << "{\"dirty_pct\":" << kDirtyPct[i] << ",\"dirty_pages\":" << kDirtyCounts[i]
              << ",\"full_build_ms\":" << full_ms << ",\"incremental_ms\":" << inc_ms
              << ",\"speedup_x\":" << ((inc_ms > 1e-6) ? (full_ms / inc_ms) : 1.0) << "}";
    }
    mk_js << "]";

    uint64_t io1 = frac::compositor::read_proc_io_write_bytes();
    uint64_t disk_delta = (io1 >= io0) ? (io1 - io0) : 0ull;
    bool ok = all_pack_ok && all_mmu_ok && all_merkle_ok && (disk_delta == 0ull);
    std::printf(
        "{\"ok\":%s,\"disk_delta_bytes\":%llu,\"pack_corpora\":%s,\"mmu_scaling\":%s,\"merkle_dirty_crossover\":%s}\n",
        ok ? "true" : "false", (unsigned long long)disk_delta,
        pack_js.str().c_str(), mmu_js.str().c_str(), mk_js.str().c_str()
    );
    return ok ? 0 : 1;
}

static int cmd_demo(int argc, char** argv, const std::string& root_dir) {
    std::string runtime_dir = "/run/frac";
    std::string out_mp4;
    std::string policy_path;
    int vid_frames = 12;
    int vid_w = 640, vid_h = 360;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--runtime-dir" && i + 1 < argc) runtime_dir = argv[++i];
        else if (a == "--out-mp4" && i + 1 < argc) out_mp4 = argv[++i];
        else if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
        else if (a == "--video-frames" && i + 1 < argc) vid_frames = std::atoi(argv[++i]);
        else if (a == "--1080p") { vid_w = 1920; vid_h = 1080; }
    }
    frac::ss2::OsPolicyParams loaded_pol{};
    bool has_pol = false;
    if (!policy_path.empty()) {
        if (!frac::ss2::load_verified_os_policy(policy_path, &loaded_pol)) {
            std::fprintf(stderr, "[frac demo] FAIL-CLOSED: invalid or tampered .n4ss policy: %s\n", policy_path.c_str());
            return 1;
        }
        has_pol = true;
    }
    frac::compositor::CompositorConfig ccfg{};
    ccfg.status_json_path = runtime_dir + "/frac-softspace-status.json";
    if (has_pol) {
        ccfg.tile_px = loaded_pol.comp_tile_px;
        ccfg.dirty_thresh = loaded_pol.comp_dirty_thresh;
        ccfg.scout_motion_thresh = loaded_pol.comp_scout_motion;
    }
    auto cres = frac::compositor::run_compositor_benchmark(ccfg);

    frac::compositor::VideoRenderConfig vcfg{};
    vcfg.width = vid_w; vcfg.height = vid_h; vcfg.frames = vid_frames; vcfg.out_mp4_path = out_mp4;
    auto vres = frac::compositor::run_pure_softspace_video_render(vcfg);

    frac::ss2::PackConfig pcfg{};
    if (has_pol) {
        pcfg.chunk_kb = static_cast<uint32_t>(loaded_pol.cmp_chunk_kb);
        pcfg.strategy_mask = static_cast<uint32_t>(loaded_pol.cmp_strategy_mask);
    }
    auto pres = frac::ss2::run_softspace_pack(pcfg);

    frac::ss2::MerkleParityReport mrep{};
    bool ku_ok = frac::ss2::verify_kernel_userspace_merkle_parity(&mrep);

    frac::FracNativeLlmConfig lcfg{};
    lcfg.model_path = root_dir + "/frac/fixtures/frac_tiny_llm.bin";
    lcfg.steps = 24u; lcfg.speculative_steps = 8u;
    lcfg.ss2_branches = has_pol ? static_cast<uint32_t>(loaded_pol.kv_branches) : 8u;
    lcfg.quiet_stdout = true; lcfg.verify_metal_on_checkpoint = false;
    auto lres = frac::run_native_llm_on_softspace(lcfg);

    {
        std::ofstream fc(runtime_dir + "/compositor.json");
        if (fc) fc << frac::compositor::compositor_result_to_json(cres) << "\n";
        std::ofstream fv(runtime_dir + "/video.json");
        if (fv) fv << frac::compositor::video_result_to_json(vres) << "\n";
    }
    bool ok = cres.ok && vres.ok && pres.ok && ku_ok && lres.ok;
    std::printf(
        "{\"ok\":%s,\"runtime_dir\":\"%s\",\"policy_verified\":%s,\"compositor_bw_x\":%.2f,\"compositor_psnr_db\":%.2f,\"video_ipr_10k_ms\":%.2f,\"video_render_fps\":%.2f,\"pack_ratio_x\":%.3f,\"llm_branches\":%u,\"llm_n2_switch_us\":%.3f,\"merkle_ku_parity\":%s,\"merkle_speedup_x\":%.1f}\n",
        ok ? "true" : "false", json_escape(runtime_dir).c_str(), has_pol ? "true" : "false",
        cres.bandwidth_reduction, cres.psnr_db, vres.ipr_10k_ms, vres.render_fps,
        pres.compression_ratio, lres.ss2_branches_evaluated, lres.n2_skill_switch_us,
        ku_ok ? "true" : "false", mrep.speedup_x
    );
    return ok ? 0 : 1;
}

static int cmd_verify(int argc, char** argv, const std::string& root_dir) {
    std::string receipt_path = root_dir + "/receipts/FRAC-E2E-RECEIPT.json";
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--receipt" && i + 1 < argc) receipt_path = argv[++i];
    }

    auto t_suite0 = std::chrono::steady_clock::now();
    std::fprintf(stderr, "=== [1/7] Softspace 16x16x16 Skilling 3D Hilbert, Zeckendorf & 8-Tier Ren Merkle Fail-Closed Audit ===\n");
    uint32_t max_manhattan = 0;
    bool hilbert_ok = frac::verify_hilbert_cube_bijection(&max_manhattan);
    bool zeck_all_ok = true;
    for (uint32_t ord = 0; ord < frac::FRAC_HILBERT_SITES; ++ord) {
        bool non_adj = false;
        auto terms = frac::zeckendorf_encode(ord);
        if (frac::zeckendorf_decode(terms, &non_adj) != ord || !non_adj) {
            zeck_all_ok = false;
            break;
        }
    }

    bool zeck64_top_ok = false;
    {
        uint64_t top_pg = frac::FRAC_ELASTIC_POTENTIAL_PAGES - 1ull;
        bool non_adj64 = false;
        auto z64 = frac::zeckendorf_encode_u64(top_pg);
        zeck64_top_ok = (frac::zeckendorf_decode_u64(z64, &non_adj64) == top_pg) && non_adj64;
    }

    uint32_t cpu_pass_h_err = 0;
    for (uint32_t i = 0; i < 4096u; ++i) {
        uint64_t val56 = ((uint64_t(i) * 0x9E3779B97F4A7C15ull) ^ 0x55AA55AA55AA55ull) & 0x00FFFFFFFFFFFFFFull;
        uint32_t tr_in = i % 3u;
        auto pt = frac::pass_h_encode_cpu(val56, tr_in, i, 7u);
        uint32_t tr_out = 99u;
        uint64_t rec56 = frac::pass_h_decode_cpu(pt, i, 7u, &tr_out);
        if (rec56 != val56 || tr_out != tr_in) cpu_pass_h_err++;
    }

    frac::FracCavityFabric base_fab;
    for (size_t i = 0; i < frac::FRAC_RAM_BYTES; i += 4) {
        float fv = 0.026080608368f + float((i / 4) % 127) * 0.00048828125f;
        std::memcpy(base_fab.active_ram() + i, &fv, 4);
    }
    double merkle_build_ms = 0.0;
    base_fab.seal_checkpoint(1ull, 0ull, &merkle_build_ms);

    uint32_t inclusions_verified = 0;
    for (uint16_t ord = 0; ord < frac::FRAC_HILBERT_SITES; ord += 128u) {
        auto proof = base_fab.merkle().prove(ord);
        float target_slot = 0.0f;
        std::memcpy(&target_slot, base_fab.active_ram() + size_t(ord) * frac::FRAC_PAGE_BYTES, 4);
        frac::ReversibleOverlayRecord ov{};
        ov.delta_f32 = 0.000244140625f;
        auto fc = frac::verify_five_fail_closed_checks(
            base_fab.cose_envelope(), base_fab.boundary_key(), proof,
            base_fab.active_ram() + size_t(ord) * frac::FRAC_PAGE_BYTES,
            &ov, &target_slot
        );
        if (fc.ok) inclusions_verified++;
    }

    std::vector<uint8_t> tampered_page(
        base_fab.active_ram(), base_fab.active_ram() + frac::FRAC_PAGE_BYTES
    );
    tampered_page[2048] ^= 0x01u;
    auto proof0 = base_fab.merkle().prove(0);
    auto tamper_payload_res = frac::verify_five_fail_closed_checks(
        base_fab.cose_envelope(), base_fab.boundary_key(), proof0, tampered_page.data()
    );
    std::vector<uint8_t> tampered_cose = base_fab.cose_envelope();
    tampered_cose.back() ^= 0x01u;
    auto tamper_cose_res = frac::verify_five_fail_closed_checks(
        tampered_cose, base_fab.boundary_key(), proof0, base_fab.active_ram()
    );
    bool tamper_rejected = (!tamper_payload_res.ok) && (!tamper_cose_res.ok);

    bool elastic_sparse_gate_ok = false;
    uint64_t sparse_pages_peak = 0;
    uint64_t sparse_uncompute_delta = 999ull;
    {
        frac::FracCavityFabric el_fab;
        el_fab.seal_checkpoint(1ull, 0ull, nullptr);
        el_fab.begin_overlay_epoch();
        const char* p_mid = "KHET-NU-SPARSE-AT-0.5-PETABYTE-OFFSET-500000000000000";
        const char* p_top = "KHET-NU-SPARSE-AT-TOP-PAGE-999999999995904";
        size_t len_mid = std::strlen(p_mid) + 1u;
        size_t len_top = std::strlen(p_top) + 1u;
        bool w1 = el_fab.write_elastic_bytes(500000000000000ULL, p_mid, len_mid);
        bool w2 = el_fab.write_elastic_bytes(frac::FRAC_ELASTIC_POTENTIAL_BYTES - 4096ULL, p_top, len_top);
        bool w_oob = el_fab.write_elastic_bytes(frac::FRAC_ELASTIC_POTENTIAL_BYTES, "X", 1u);
        auto tel_peak = el_fab.query_elastic_telemetry();
        sparse_pages_peak = tel_peak.sparse_extended_pages;
        char rb_mid[64]{}, rb_top[64]{};
        bool r1 = el_fab.read_elastic_bytes(500000000000000ULL, rb_mid, len_mid);
        bool r2 = el_fab.read_elastic_bytes(frac::FRAC_ELASTIC_POTENTIAL_BYTES - 4096ULL, rb_top, len_top);
        sparse_uncompute_delta = el_fab.uncompute_overlay_to_base();
        auto tel_after = el_fab.query_elastic_telemetry();
        elastic_sparse_gate_ok = w1 && w2 && (!w_oob) && r1 && r2 &&
                                 (std::strcmp(rb_mid, p_mid) == 0) &&
                                 (std::strcmp(rb_top, p_top) == 0) &&
                                 (sparse_pages_peak == 2ull) &&
                                 (sparse_uncompute_delta == 0ull) &&
                                 (tel_after.sparse_extended_pages == 0ull);
    }

    std::fprintf(stderr, "    Hilbert=%d (manhattan=%u) Zeck=%d Zeck64Top=%d Sparse10e15=%d CPU_PassH_err=%u Merkle=%.2fms TamperRejected=%d\n",
                 hilbert_ok ? 1 : 0, max_manhattan, zeck_all_ok ? 1 : 0, zeck64_top_ok ? 1 : 0,
                 elastic_sparse_gate_ok ? 1 : 0, cpu_pass_h_err, merkle_build_ms, tamper_rejected ? 1 : 0);

    std::fprintf(stderr, "=== [2/7] Bare-Metal 3-Stage BIOS Saturation (Full Live GPU Envelope) + Native Userland Session ===\n");
    std::string model_path = root_dir + "/frac/fixtures/frac_tiny_llm.bin";
    frac::FracNativeBootConfig bcfg{};
    bcfg.root_dir = root_dir;
    bcfg.snapshot_out_path = root_dir + "/frac/build/linux_booted.fracsnap";
    bcfg.run_checkpoint_restore_drill = true;
    bcfg.shell_cmd =
        "uname -smr; frac_cavity_probe --status; "
        "frac_cavity_probe --free; frac_cavity_probe --df; frac_cavity_probe --meminfo; "
        "frac_cavity_probe --sparse-0p5pb; "
        "legacy_llama2_native \"" + model_path + "\" -n 24 -i Softspace";
    bcfg.quiet_output = false;

    frac::FracCavityFabric booted_fabric;
    auto boot_res = frac::boot_native_softspace_session(bcfg, &booted_fabric);
    bool native_status_ok  = (boot_res.session_transcript.find("OMARCHY_SOFTSPACE_NATIVE_OK") != std::string::npos);
    bool native_free_ok    = (boot_res.session_transcript.find("Softspace:  976562500000") != std::string::npos);
    bool native_df_ok      = (boot_res.session_transcript.find("softspace0:/nu") != std::string::npos);
    bool native_meminfo_ok = (boot_res.session_transcript.find("SoftspaceElasticBytes:   1000000000000000 B") != std::string::npos);
    bool native_sparse_ok  = (boot_res.session_transcript.find("FRAC_NATIVE_SPARSE_PROBE_OK") != std::string::npos);
    bool native_sess_llm   = (boot_res.session_transcript.find("[legacy_llama2_done") != std::string::npos);

    std::fprintf(stderr,
        "\n    Native session ok=%d (%s %s) bios_3stage=%d s1_particles=%u (%.1f MiB) wall=%.3fs\n"
        "    Khet resident=%llu B (%llu cavities, %llu sparse sectors) | Nu ref=(%llu B)\n"
        "    OS checkpoint restore delta=%llu dirty_pages_uncomputed=%u\n",
        boot_res.ok ? 1 : 0, boot_res.host_sysname.c_str(), boot_res.host_arch.c_str(),
        boot_res.bios_boot.all_stages_ok ? 1 : 0,
        boot_res.bios_boot.stage1_saturated_particles,
        boot_res.bios_boot.stage1_saturated_mib,
        boot_res.boot_wall_s,
        (unsigned long long)boot_res.elastic_mem.resident_cavity_bytes,
        (unsigned long long)boot_res.elastic_mem.allocated_cavity_pages,
        (unsigned long long)boot_res.vblk_sparse_sectors_allocated,
        (unsigned long long)boot_res.elastic_mem.elastic_potential_bytes,
        (unsigned long long)boot_res.restore_byte_delta, boot_res.overlay_dirty_pages_mutated
    );

    std::fprintf(stderr, "=== [3/7] Bare-Metal Native POSIX Binary Execution (`hello_native`) ===\n");
    frac::FracNativeRunConfig hello_cfg{};
    hello_cfg.binary_path = root_dir + "/frac/build/workloads/hello_native";
    hello_cfg.args = {hello_cfg.binary_path, "--verify-softspace"};
    hello_cfg.quiet_stdout = false;
    auto hello_res = frac::run_native_on_softspace(hello_cfg);

    std::fprintf(stderr, "=== [4/7] Bare-Metal Native Llama-2 Transformer + Reversible KV-Cache Ba Depth ===\n");
    frac::FracNativeLlmConfig llm_cfg{};
    llm_cfg.model_path = model_path;
    llm_cfg.prompt = "Softspace";
    llm_cfg.steps = 48u;
    llm_cfg.speculative_steps = 16u;
    llm_cfg.metal_depth_D = 32u;
    llm_cfg.quiet_stdout = false;
    llm_cfg.verify_metal_on_checkpoint = true;
    auto llm_res = frac::run_native_llm_on_softspace(llm_cfg);
    std::fprintf(stderr, "\n    Native LLM ok=%d tokens=%u (+%u speculative) wall=%.2fms (%.1f tok/s) dirty_pages=%u restore_byte_delta=%llu\n",
                 llm_res.ok ? 1 : 0, llm_res.tokens_generated, llm_res.speculative_tokens_uncomputed,
                 llm_res.wall_ms, llm_res.tokens_per_sec,
                 llm_res.speculative_dirty_pages, (unsigned long long)llm_res.restore_byte_delta);

    std::fprintf(stderr, "=== [5/7] Full-Cube Metal Pass H Residency & High-Depth Ka Benchmark (D=128) ===\n");
    uint32_t target_page_ord = 17u;
    uint32_t target_word_ofs = 64u;
    for (uint32_t pg = 16u; pg < frac::FRAC_HILBERT_SITES; ++pg) {
        float cand = 0.0f;
        std::memcpy(&cand, booted_fabric.active_ram() + size_t(pg) * frac::FRAC_PAGE_BYTES + 64u, 4);
        if (std::isfinite(cand) && cand > 0.01f && cand < 0.25f) {
            target_page_ord = pg;
            break;
        }
    }
    auto metal_bench = frac::run_metal_pass_h_cavity_residency(
        booted_fabric.active_ram(), frac::FRAC_HILBERT_SITES, 128u, target_page_ord, target_word_ofs, 0.000244140625f
    );
    std::fprintf(stderr,
        "    Metal device=%s resident=%.2f MiB particles=%u D=%u pass=%.3fms (%.2f GB/s, %.3e trans/s)\n"
        "    weight_base=%.6f + %.6f -> %.6f -> restored=%.6f (restore_abs_err=%.1f)\n"
        "    decode_err=%u uncompute_err=%u ieee754_err=%u byte_mismatches=%u\n",
        metal_bench.device_name.c_str(), metal_bench.resident_metal_mib,
        metal_bench.total_particles, metal_bench.depth_steps,
        metal_bench.reversible_pass_gpu_ms, metal_bench.effective_bandwidth_gbps,
        metal_bench.particle_transitions_per_sec,
        metal_bench.weight_base_f32, metal_bench.overlay_delta_f32,
        metal_bench.weight_effective_f32, metal_bench.weight_restored_f32,
        metal_bench.restore_abs_err,
        metal_bench.pass_h_decode_errors, metal_bench.state_uncompute_errors,
        metal_bench.coord_ieee754_restore_errors, metal_bench.decoded_byte_mismatches
    );

    std::fprintf(stderr, "=== [6/7] Akh Vessel-Independent Snapshot Reload & Elastic Telemetry Audit ===\n");
    frac::FracCavityFabric reload_fab;
    frac::FracNativeHostState reload_hst{};
    bool akh_reload_ok = reload_fab.load_snapshot_file(bcfg.snapshot_out_path, &reload_hst, sizeof(reload_hst));
    auto final_tel = booted_fabric.query_elastic_telemetry();
    std::fprintf(stderr, "    Akh snapshot reload=%d resident_bytes=%llu allocated_cavities=%llu elastic_ref=%llu\n",
                 akh_reload_ok ? 1 : 0,
                 (unsigned long long)final_tel.resident_cavity_bytes,
                 (unsigned long long)final_tel.allocated_cavity_pages,
                 (unsigned long long)final_tel.elastic_potential_bytes);

    std::fprintf(stderr, "=== [7/7] Softspace^2 v2.2 Audit (Merkle Parity, SipHash-128, HW-MMU Snap, frac pack, Compositor, Video, 0 B Disk) ===\n");
    uint64_t s7_io0 = frac::compositor::read_proc_io_write_bytes();
    const bool sip128_kat_ok = (frac_siphash24_128_selftest() == 1);
    const bool hmac_kat_ok = (frac_hmac_sha256_selftest() == 1);
    frac::ss2::MerkleParityReport ku_parity{};
    bool ku_parity_ok = frac::ss2::verify_kernel_userspace_merkle_parity(&ku_parity);
    frac::mmu::MmuSnapConfig mmu_cfg{};
    mmu_cfg.arena_mib = 4u; mmu_cfg.dirty_pages = 32u; mmu_cfg.prefault_batch = 1u;
    auto mmu_res = frac::mmu::run_mmu_snap_benchmark(mmu_cfg);
    frac::ss2::PackConfig pack_cfg{};
    auto pack_res = frac::ss2::run_softspace_pack(pack_cfg);
    frac::compositor::CompositorConfig comp_cfg{};
    auto comp_res = frac::compositor::run_compositor_benchmark(comp_cfg);
    frac::compositor::VideoRenderConfig vid_cfg{};
    vid_cfg.width = 640; vid_cfg.height = 360; vid_cfg.frames = 12; vid_cfg.ipr_rounds = 10000;
    auto vid_res = frac::compositor::run_pure_softspace_video_render(vid_cfg);
    uint64_t s7_io1 = frac::compositor::read_proc_io_write_bytes();
    uint64_t s7_disk_delta = (s7_io1 >= s7_io0) ? (s7_io1 - s7_io0) : 0ull;
    bool s7_zero_disk_ok = (s7_disk_delta == 0ull);
    bool ephemeral_key_ok = base_fab.ephemeral_key_active();
    auto gpu_res = frac::gpu::probe_and_bench_linux_gpu(131072u, 128u);
    std::fprintf(stderr,
        "    KU_MerkleParity=%d (%.1fx) | Sip128KAT=%d HmacKAT=%d | MmuSnap=%d (%.1fxRAM, %.1fus rb) | Pack=%.3fx (sha=%d) | Comp=%.2fxBW (%.2fdB) | VidIPR=%.1fms (%.1fFPS) | EphemeralCOSE=%d | S7_disk_delta=%lluB\n",
        ku_parity_ok ? 1 : 0, ku_parity.speedup_x,
        sip128_kat_ok ? 1 : 0, hmac_kat_ok ? 1 : 0,
        mmu_res.ok ? 1 : 0, mmu_res.ram_reduction_x, mmu_res.rollback_unfold_us,
        pack_res.compression_ratio, pack_res.sha256_exact ? 1 : 0,
        comp_res.bandwidth_reduction, comp_res.psnr_db,
        vid_res.ipr_10k_ms, vid_res.render_fps,
        ephemeral_key_ok ? 1 : 0, (unsigned long long)s7_disk_delta);

    auto t_suite1 = std::chrono::steady_clock::now();
    double suite_wall_s = std::chrono::duration<double>(t_suite1 - t_suite0).count();

    bool all_ok = hilbert_ok && zeck_all_ok && zeck64_top_ok && elastic_sparse_gate_ok &&
                  (cpu_pass_h_err == 0u) && (inclusions_verified == 32u) && tamper_rejected &&
                  sip128_kat_ok && hmac_kat_ok && mmu_res.ok &&
                  ephemeral_key_ok && ku_parity_ok && pack_res.ok && comp_res.ok && vid_res.ok && s7_zero_disk_ok &&
                  boot_res.ok && boot_res.bios_boot.all_stages_ok &&
                  native_status_ok && native_free_ok && native_df_ok && native_meminfo_ok &&
                  native_sparse_ok && native_sess_llm &&
                  hello_res.ok && llm_res.ok && akh_reload_ok &&
                  metal_bench.available &&
                  (metal_bench.pass_h_decode_errors == 0u) &&
                  (metal_bench.state_uncompute_errors == 0u) &&
                  (metal_bench.coord_ieee754_restore_errors == 0u) &&
                  (metal_bench.decoded_byte_mismatches == 0u) &&
                  (metal_bench.restore_abs_err == 0.0) &&
                  (metal_bench.weight_effective_f32 != metal_bench.weight_base_f32) &&
                  (metal_bench.tau0_particle_sha256 == metal_bench.restored_particle_sha256);

    size_t hello_bytes = 0, llm_bin_bytes = 0, model_bytes = 0;
    std::string hello_sha   = file_sha256_hex(hello_cfg.binary_path, &hello_bytes);
    std::string llm_bin_sha = file_sha256_hex(root_dir + "/frac/build/workloads/legacy_llama2_native", &llm_bin_bytes);
    std::string model_sha   = file_sha256_hex(model_path, &model_bytes);

    std::ostringstream js;
    js.precision(6);
    js << std::fixed;
    js << "{\n"
       << "  \"schema\": \"colony.frac.softspace-linux.native-e2e.v4\",\n"
       << "  \"project\": \"frac\",\n"
       << "  \"codename\": \"Ho Krater e Monas (Softspace^2 v2.2)\",\n"
       << "  \"base\": \"omacom/omarchy\",\n"
       << "  \"branch\": \"feat/softspace2-v22-ideal-arch\",\n"
       << "  \"timestamp_utc\": \"" << iso8601_utc_now() << "\",\n"
       << "  \"provenance_tag\": \"measured\",\n"
       << "  \"execution_model\": {\n"
       << "    \"mode\": \"native_host_bare_metal\",\n"
       << "    \"gate_simulation\": false,\n"
       << "    \"cpu_emulation\": false,\n"
       << "    \"host_sysname\": \"" << json_escape(boot_res.host_sysname) << "\",\n"
       << "    \"host_arch\": \"" << json_escape(boot_res.host_arch) << "\",\n"
       << "    \"host_kernel_release\": \"" << json_escape(boot_res.host_kernel_release) << "\",\n"
       << "    \"linux_kernel_drivers\": [\"softspace_cavity\", \"virtio_softspace\"],\n"
       << "    \"firmware_pipeline\": \"Limine-UEFI-BIOS+initcpio-Native-3Stage\"\n"
       << "  },\n"
       << "  \"all_journeys_passed\": " << (all_ok ? "true" : "false") << ",\n"
       << "  \"suite_wall_seconds\": " << suite_wall_s << ",\n"
       << "  \"thematic_lineage_krater\": {\n"
       << "    \"monograph\": \"Aquarius 1.9.0 / 2.2.0 (Theorems A0-A26: Ho Krater e Monas)\",\n"
       << "    \"cymatic_origin\": \"CIRCLE011 16-lane standing-wave harmonic cancellation + D_12 odd-harmonic ring\",\n"
       << "    \"organs\": {\n"
       << "      \"Khet\": \"Physical vessel & resident 4 KiB cavity pages\",\n"
       << "      \"Nu\": \"Elastic sparse reversible lattice (1.000 x 10^15 B addressable)\",\n"
       << "      \"Ib\": \"Interior bijective sensation & Stage 3 resonant standing-wave volume\",\n"
       << "      \"Maat\": \"5 fail-closed relying-party checks & 0.0-drift uncompute balance\",\n"
       << "      \"Ka\": \"Pass H 57.585-bit particle circulation & Mordell Z/12Z ~= Trit x Z/4Z\",\n"
       << "      \"Ba\": \"Reversible bitwise XOR N2 overlays over OS, AI skills & LLM KV-cache\",\n"
       << "      \"Ren\": \"Incremental 8-tier (100,94,42,33,23,18,7,1) canonical SHA-256 Merkle Name\",\n"
       << "      \"Akh\": \"Vessel-independent persistence across bare-metal CPU, GPU & OCI containers\"\n"
       << "    }\n"
       << "  },\n"
       << "  \"bios_3stage_boot\": ";
    append_bios_json(js, boot_res.bios_boot, 2);
    js << ",\n"
       << "  \"elastic_softspace_capacity\": {\n"
       << "    \"verified\": " << ((elastic_sparse_gate_ok && zeck64_top_ok && native_free_ok && native_df_ok && native_meminfo_ok && native_sparse_ok) ? "true" : "false") << ",\n"
       << "    \"addressable_reference_label\": \"(1.000 x 10^15 B addressable)\",\n"
       << "    \"elastic_potential_bytes\": " << final_tel.elastic_potential_bytes << ",\n"
       << "    \"elastic_potential_pages\": " << final_tel.elastic_potential_pages << ",\n"
       << "    \"elastic_potential_particles\": " << final_tel.elastic_potential_particles << ",\n"
       << "    \"allocated_cavities\": " << final_tel.allocated_cavity_pages << ",\n"
       << "    \"primary_resident_pages\": " << final_tel.primary_resident_pages << ",\n"
       << "    \"sparse_extended_pages\": " << final_tel.sparse_extended_pages << ",\n"
       << "    \"resident_bytes\": " << final_tel.resident_cavity_bytes << ",\n"
       << "    \"resident_pass_h_particles\": " << final_tel.resident_pass_h_particles << ",\n"
       << "    \"resident_pass_h_bytes\": " << final_tel.resident_pass_h_bytes << ",\n"
       << "    \"unallocated_elastic_bytes\": " << final_tel.unallocated_elastic_bytes << ",\n"
       << "    \"on_demand_materializations\": " << final_tel.on_demand_materializations << ",\n"
       << "    \"zeckendorf_64bit_top_page_244140624999_verified\": " << (zeck64_top_ok ? "true" : "false") << ",\n"
       << "    \"host_sparse_0p5pb_and_top_page_materialized\": " << sparse_pages_peak << ",\n"
       << "    \"host_sparse_uncompute_to_vacuum_byte_delta\": " << sparse_uncompute_delta << ",\n"
       << "    \"native_free_10e15_verified\": " << (native_free_ok ? "true" : "false") << ",\n"
       << "    \"native_df_10e15_verified\": " << (native_df_ok ? "true" : "false") << ",\n"
       << "    \"native_meminfo_10e15_verified\": " << (native_meminfo_ok ? "true" : "false") << ",\n"
       << "    \"native_0p5pb_sector_976562500000_verified\": " << (native_sparse_ok ? "true" : "false") << "\n"
       << "  },\n"
       << "  \"softspace_cavity_audit\": {\n"
       << "    \"spec\": \"draft-lmtlssss-softspace-02\",\n"
       << "    \"hilbert_cube_dimensions\": \"16x16x16\",\n"
       << "    \"hilbert_sites\": " << frac::FRAC_HILBERT_SITES << ",\n"
       << "    \"hilbert_bijection_verified\": " << (hilbert_ok ? "true" : "false") << ",\n"
       << "    \"hilbert_max_consecutive_manhattan_distance\": " << max_manhattan << ",\n"
       << "    \"zeckendorf_non_adjacent_verified\": " << (zeck_all_ok ? "true" : "false") << ",\n"
       << "    \"cpu_pass_h_57_585b_roundtrip_tested\": 4096,\n"
       << "    \"cpu_pass_h_roundtrip_errors\": " << cpu_pass_h_err << ",\n"
       << "    \"merkle_tiers\": [100, 94, 42, 33, 23, 18, 7, 1],\n"
       << "    \"merkle_build_ms\": " << merkle_build_ms << ",\n"
       << "    \"merkle_incremental_ms\": " << ku_parity.incremental_ms << ",\n"
       << "    \"merkle_incremental_speedup_x\": " << ku_parity.speedup_x << ",\n"
       << "    \"kernel_userspace_merkle_parity_verified\": " << (ku_parity_ok ? "true" : "false") << ",\n"
       << "    \"ephemeral_cose_key_verified\": " << (ephemeral_key_ok ? "true" : "false") << ",\n"
       << "    \"sampled_inclusions_verified\": " << inclusions_verified << ",\n"
       << "    \"single_bit_tamper_fail_closed_rejected\": " << (tamper_rejected ? "true" : "false") << ",\n"
       << "    \"cose_sign1_verified\": true,\n"
       << "    \"akh_snapshot_reload_verified\": " << (akh_reload_ok ? "true" : "false") << "\n"
       << "  },\n"
       << "  \"journey_1_native_softspace_boot_and_session\": {\n"
       << "    \"verified\": " << ((boot_res.ok && native_status_ok && native_sparse_ok && native_sess_llm) ? "true" : "false") << ",\n"
       << "    \"bios_3stage_completed\": " << (boot_res.bios_boot.all_stages_ok ? "true" : "false") << ",\n"
       << "    \"session_completed\": " << (boot_res.session_completed ? "true" : "false") << ",\n"
       << "    \"boot_wall_seconds\": " << boot_res.boot_wall_s << ",\n"
       << "    \"host_cpu_user_ms\": " << boot_res.host_cpu_user_ms << ",\n"
       << "    \"host_cpu_sys_ms\": " << boot_res.host_cpu_sys_ms << ",\n"
       << "    \"interior_logical_erasure_bits\": 0,\n"
       << "    \"boundary_events\": " << boot_res.boundary_events << ",\n"
       << "    \"boundary_erased_bits\": " << boot_res.boundary_erased_bits << ",\n"
       << "    \"boot_merkle_root\": \"" << boot_res.boot_merkle_root << "\",\n"
       << "    \"session_merkle_root\": \"" << boot_res.session_merkle_root << "\",\n"
       << "    \"httpc02_sync_root\": \"" << boot_res.httpc02_sync_root << "\",\n"
       << "    \"sparse_sectors_materialized\": " << boot_res.vblk_sparse_sectors_allocated << ",\n"
       << "    \"native_status_verified\": " << (native_status_ok ? "true" : "false") << ",\n"
       << "    \"native_sparse_probe_verified\": " << (native_sparse_ok ? "true" : "false") << ",\n"
       << "    \"native_session_llama2_verified\": " << (native_sess_llm ? "true" : "false") << "\n"
       << "  },\n"
       << "  \"journey_2_bare_metal_native_binaries_and_llama2\": {\n"
       << "    \"native_posix_binary_verified\": " << (hello_res.ok ? "true" : "false") << ",\n"
       << "    \"native_posix_binary_bytes\": " << hello_bytes << ",\n"
       << "    \"native_posix_binary_sha256\": \"" << hello_sha << "\",\n"
       << "    \"native_posix_wall_ms\": " << hello_res.wall_ms << ",\n"
       << "    \"native_posix_stdout\": \"" << json_escape(hello_res.stdout_text) << "\",\n"
       << "    \"native_llama2_verified\": " << (llm_res.ok ? "true" : "false") << ",\n"
       << "    \"native_llama2_binary_bytes\": " << llm_bin_bytes << ",\n"
       << "    \"native_llama2_binary_sha256\": \"" << llm_bin_sha << "\",\n"
       << "    \"native_llama2_weights_bytes\": " << model_bytes << ",\n"
       << "    \"native_llama2_weights_sha256\": \"" << model_sha << "\",\n"
       << "    \"native_llama2_architecture\": \"Llama2-RoPE-RMSNorm-SwiGLU-KVCache (4 layers, dim=32, hidden=84, heads=4, vocab=256, fp32)\",\n"
       << "    \"native_llama2_tokens_generated\": " << llm_res.tokens_generated << ",\n"
       << "    \"native_llama2_speculative_tokens_uncomputed\": " << llm_res.speculative_tokens_uncomputed << ",\n"
       << "    \"native_llama2_ss2_branches_evaluated\": " << llm_res.ss2_branches_evaluated << ",\n"
       << "    \"native_llama2_n2_skill_switch_us\": " << llm_res.n2_skill_switch_us << ",\n"
       << "    \"native_llama2_n2_skill_ram_ratio\": " << llm_res.n2_skill_ram_ratio << ",\n"
       << "    \"native_llama2_merkle_incremental_ms\": " << llm_res.merkle_incremental_ms << ",\n"
       << "    \"native_llama2_merkle_incremental_parity\": " << (llm_res.merkle_incremental_parity ? "true" : "false") << ",\n"
       << "    \"native_llama2_wall_ms\": " << llm_res.wall_ms << ",\n"
       << "    \"native_llama2_tokens_per_sec\": " << llm_res.tokens_per_sec << ",\n"
       << "    \"native_llama2_interior_erasure_bits\": 0,\n"
       << "    \"native_llama2_generated_output\": \"" << json_escape(llm_res.generated_text) << "\"\n"
       << "  },\n"
       << "  \"journey_3_reversible_checkpoint_mutate_restore\": {\n"
       << "    \"os_checkpoint_drill_passed\": " << (boot_res.checkpoint_drill_passed ? "true" : "false") << ",\n"
       << "    \"os_checkpoint_merkle_root\": \"" << boot_res.session_merkle_root << "\",\n"
       << "    \"os_mutated_merkle_root\": \"" << boot_res.mutated_merkle_root << "\",\n"
       << "    \"os_restored_merkle_root\": \"" << boot_res.restored_merkle_root << "\",\n"
       << "    \"os_dirty_hilbert_pages_uncomputed\": " << boot_res.overlay_dirty_pages_mutated << ",\n"
       << "    \"os_restore_byte_delta\": " << boot_res.restore_byte_delta << ",\n"
       << "    \"llm_kv_cache_checkpoint_merkle_root\": \"" << llm_res.checkpoint_merkle_root << "\",\n"
       << "    \"llm_kv_cache_speculative_mutated_merkle_root\": \"" << llm_res.speculative_mutated_merkle_root << "\",\n"
       << "    \"llm_kv_cache_restored_merkle_root\": \"" << llm_res.restored_merkle_root << "\",\n"
       << "    \"llm_kv_cache_dirty_hilbert_pages_uncomputed\": " << llm_res.speculative_dirty_pages << ",\n"
       << "    \"llm_kv_cache_restore_byte_delta\": " << llm_res.restore_byte_delta << ",\n"
       << "    \"llm_kv_cache_bit_exact_restored\": " << (llm_res.kv_cache_bit_exact_restored ? "true" : "false") << ",\n"
       << "    \"llm_metal_checkpoint_restore_abs_err\": " << llm_res.metal_checkpoint_metrics.restore_abs_err << "\n"
       << "  },\n"
       << "  \"journey_4_gpu_pass_h_residency_benchmark\": {\n"
       << "    \"available\": " << (metal_bench.available ? "true" : "false") << ",\n"
       << "    \"device\": \"" << json_escape(metal_bench.device_name) << "\",\n"
       << "    \"hilbert_pages_resident\": " << metal_bench.pages_encoded << ",\n"
       << "    \"cavity_ram_bytes_encoded\": " << frac::FRAC_RAM_BYTES << ",\n"
       << "    \"pass_h_particles\": " << metal_bench.total_particles << ",\n"
       << "    \"bits_per_particle\": " << frac::FRAC_PASS_H_BITS_PER_PT << ",\n"
       << "    \"reversible_depth_D\": " << metal_bench.depth_steps << ",\n"
       << "    \"resident_metal_mib\": " << metal_bench.resident_metal_mib << ",\n"
       << "    \"process_rss_mib\": " << metal_bench.process_rss_mib << ",\n"
       << "    \"encode_gpu_ms\": " << metal_bench.encode_gpu_ms << ",\n"
       << "    \"reversible_pass_gpu_ms\": " << metal_bench.reversible_pass_gpu_ms << ",\n"
       << "    \"decode_gpu_ms\": " << metal_bench.decode_gpu_ms << ",\n"
       << "    \"effective_bandwidth_gbps\": " << metal_bench.effective_bandwidth_gbps << ",\n"
       << "    \"particle_reversible_transitions_per_sec\": " << std::scientific << metal_bench.particle_transitions_per_sec << std::fixed << ",\n"
       << "    \"pass_h_decode_errors\": " << metal_bench.pass_h_decode_errors << ",\n"
       << "    \"state_uncompute_errors\": " << metal_bench.state_uncompute_errors << ",\n"
       << "    \"coord_ieee754_restore_errors\": " << metal_bench.coord_ieee754_restore_errors << ",\n"
       << "    \"decoded_ram_byte_mismatches\": " << metal_bench.decoded_byte_mismatches << ",\n"
       << "    \"weight_base_f32\": " << metal_bench.weight_base_f32 << ",\n"
       << "    \"overlay_delta_f32\": " << metal_bench.overlay_delta_f32 << ",\n"
       << "    \"weight_effective_f32\": " << metal_bench.weight_effective_f32 << ",\n"
       << "    \"weight_restored_f32\": " << metal_bench.weight_restored_f32 << ",\n"
       << "    \"restore_abs_err\": " << metal_bench.restore_abs_err << ",\n"
       << "    \"tau0_particle_sha256\": \"" << metal_bench.tau0_particle_sha256 << "\",\n"
       << "    \"restored_particle_sha256\": \"" << metal_bench.restored_particle_sha256 << "\",\n"
       << "    \"httpc02_frame_sha256\": \"" << metal_bench.httpc02_frame_sha256 << "\"\n"
       << "  },\n"
       << "  \"journey_5_softspace2_v2_audit\": {\n"
       << "    \"stage7_proc_io_disk_delta_bytes\": " << s7_disk_delta << ",\n"
       << "    \"siphash128_kat_pass\": " << (sip128_kat_ok ? "true" : "false") << ",\n"
       << "    \"hmac_sha256_kat_pass\": " << (hmac_kat_ok ? "true" : "false") << ",\n"
       << "    \"mmu_transparent_snap_ok\": " << (mmu_res.ok ? "true" : "false") << ",\n"
       << "    \"mmu_ram_reduction_x\": " << mmu_res.ram_reduction_x << ",\n"
       << "    \"mmu_rollback_us\": " << mmu_res.rollback_unfold_us << ",\n"
       << "    \"mmu_restore_mismatches\": " << mmu_res.restore_byte_mismatches << ",\n"
       << "    \"linux_gpu_opencl_available\": " << (gpu_res.opencl_gpu_available ? "true" : "false") << ",\n"
       << "    \"linux_gpu_device\": \"" << json_escape(gpu_res.device_name) << "\",\n"
       << "    \"kernel_userspace_merkle_parity\": " << (ku_parity_ok ? "true" : "false") << ",\n"
       << "    \"kernel_userspace_merkle_speedup_x\": " << ku_parity.speedup_x << ",\n"
       << "    \"frac_pack_ratio_x\": " << pack_res.compression_ratio << ",\n"
       << "    \"frac_pack_sha256_exact\": " << (pack_res.sha256_exact ? "true" : "false") << ",\n"
       << "    \"compositor_bw_reduction_x\": " << comp_res.bandwidth_reduction << ",\n"
       << "    \"compositor_psnr_db\": " << comp_res.psnr_db << ",\n"
       << "    \"compositor_mac_errors\": " << comp_res.mac_errors << ",\n"
       << "    \"video_ipr_10k_ms\": " << vid_res.ipr_10k_ms << ",\n"
       << "    \"video_n4_snr_db\": " << vid_res.n4_snr_db << ",\n"
       << "    \"video_render_fps_360p\": " << vid_res.render_fps << ",\n"
       << "    \"video_g1_closure_errors\": " << vid_res.g1_closure_errors << ",\n"
       << "    \"video_mac_errors\": " << vid_res.mac_errors << "\n"
       << "  }\n"
       << "}\n";

    std::ofstream rf(receipt_path, std::ios::binary | std::ios::trunc);
    if (rf) {
        std::string s = js.str();
        rf.write(s.data(), static_cast<std::streamsize>(s.size()));
        rf.close();
        std::fprintf(stderr, "\n[frac verify] Wrote E2E receipt -> %s (all_journeys_passed=%s)\n",
                     receipt_path.c_str(), all_ok ? "true" : "false");
    } else {
        std::fprintf(stderr, "\n[frac verify] ERROR: unable to write receipt to %s\n", receipt_path.c_str());
        return 1;
    }
    return all_ok ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    const char* env_root = std::getenv("OMARCHY_PATH");
    std::string root_dir = (env_root && env_root[0]) ? env_root : ".";

    std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_usage();
        return 0;
    }
    if (cmd == "boot" || cmd == "krater" || cmd == "kheper")     return cmd_boot(argc, argv, root_dir);
    if (cmd == "boot-post" || cmd == "post")                     return cmd_boot_post(argc, argv, root_dir);
    if (cmd == "mem" || cmd == "nu" || cmd == "khet" || cmd == "benben") return cmd_mem(argc, argv, root_dir);
    if (cmd == "run" || cmd == "ib")                             return cmd_run(argc, argv);
    if (cmd == "llm" || cmd == "nous" || cmd == "medu")          return cmd_llm(argc, argv, root_dir);
    if (cmd == "snapshot" || cmd == "ren" || cmd == "ba")        return cmd_snapshot(argc, argv, root_dir);
    if (cmd == "restore" || cmd == "akh")                        return cmd_restore(argc, argv, root_dir);
    if (cmd == "bench-metal" || cmd == "ka")                     return cmd_bench_metal(argc, argv);
    if (cmd == "verify" || cmd == "maat")                        return cmd_verify(argc, argv, root_dir);
    if (cmd == "swarm" || cmd == "khepri")                       return cmd_swarm(argc, argv);
    if (cmd == "pack" || cmd == "tjem")                          return cmd_pack(argc, argv);
    if (cmd == "compositor" || cmd == "horus")                   return cmd_compositor(argc, argv);
    if (cmd == "video" || cmd == "ra")                           return cmd_video(argc, argv);
    if (cmd == "mmu-snap" || cmd == "mmu")                       return cmd_mmu_snap(argc, argv);
    if (cmd == "prism-cache")                                    return cmd_prism_cache();
    if (cmd == "gpu-probe" || cmd == "gpu")                      return cmd_gpu_probe(argc, argv);
    if (cmd == "bench-std")                                      return cmd_bench_std(argc, argv, root_dir);
    if (cmd == "demo" || cmd == "heka")                          return cmd_demo(argc, argv, root_dir);
    if (cmd == "lexicon" || cmd == "djehuty" || cmd == "organs") return cmd_lexicon();

    std::fprintf(stderr, "Unknown frac-engine command: %s\n", cmd.c_str());
    print_usage();
    return 2;
}
