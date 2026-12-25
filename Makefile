# ============================================================================
# frac v2.0 — Native Bare-Metal & Containerized Linux for Pure-Softspace^2
# Top-Level Build, Two-Speed IPR Hybrid Swarm & Zero-Trust Verification Makefile
# ============================================================================

UNAME_S := $(shell uname -s)
BUILD_DIR    := frac/build
WORKLOAD_DIR := $(BUILD_DIR)/workloads
RV32_BUILD_DIR := $(BUILD_DIR)/rv32_compat
RV32_WORKLOAD_DIR := $(BUILD_DIR)/rv32_workloads
ENGINE       := $(BUILD_DIR)/frac-engine
RV32_LIB     := $(BUILD_DIR)/librv32_compat.a
AR           ?= ar
RV_CLANG     ?= $(shell if [ -x /opt/homebrew/opt/llvm/bin/clang ]; then echo /opt/homebrew/opt/llvm/bin/clang; else command -v clang || true; fi)

ifeq ($(UNAME_S),Darwin)
CC        ?= clang
CXX       ?= clang++
OMP_FLAGS :=
METAL_OBJS := $(BUILD_DIR)/frac_metal_cavity.o
LDFLAGS   := -framework Metal -framework Foundation -lm
else
CC        ?= gcc
CXX       ?= g++
OMP_FLAGS := -fopenmp
METAL_OBJS :=
LDFLAGS   := -fopenmp -lm -pthread -ldl
endif

CFLAGS   := -O3 -std=c11 $(OMP_FLAGS) -Wall -Wextra -Werror -Ifrac/include
CXXFLAGS := -O3 -std=c++17 $(OMP_FLAGS) -Wall -Wextra -Werror -Ifrac/include

COMMON_OBJS := \
	$(BUILD_DIR)/frac_cavity.o \
	$(BUILD_DIR)/frac_native_runtime.o \
	$(BUILD_DIR)/frac_compositor.o \
	$(BUILD_DIR)/frac_mmu_snap.o \
	$(BUILD_DIR)/frac_gpu_probe.o \
	$(BUILD_DIR)/frac_softspace2.o \
	$(BUILD_DIR)/frac_main.o

NATIVE_WORKLOADS := \
	$(WORKLOAD_DIR)/hello_native \
	$(WORKLOAD_DIR)/frac_cavity_probe \
	$(WORKLOAD_DIR)/legacy_llama2_native

RV32_COMPAT_OBJS := \
	$(RV32_BUILD_DIR)/frac_exec.o \
	$(RV32_BUILD_DIR)/frac_kernel.o \
	$(RV32_BUILD_DIR)/rv32ima_core_native.o

RV32_SYSROOT_INC := frac/legacy/rv32_compat/workloads/rv32_linux_sysroot/include
RV32_SYSROOT_RT  := frac/legacy/rv32_compat/workloads/rv32_linux_sysroot/rv32_libc_libm_rt.c
RV32_WORKLOAD_ELFS := \
	$(RV32_WORKLOAD_DIR)/frac_guest_probe.elf \
	$(RV32_WORKLOAD_DIR)/frac_mem_guest.elf

.PHONY: all host workloads rv32-compat rv32-workloads swarm demo verify bench-metal bench-std mmu-snap gpu-probe clean

all: host workloads rv32-compat rv32-workloads

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(WORKLOAD_DIR):
	@mkdir -p $(WORKLOAD_DIR)

$(RV32_BUILD_DIR):
	@mkdir -p $(RV32_BUILD_DIR)

$(RV32_WORKLOAD_DIR):
	@mkdir -p $(RV32_WORKLOAD_DIR)

$(BUILD_DIR)/frac_cavity.o: frac/src/frac_cavity.cpp frac/include/frac_cavity.h frac/include/frac_merkle_canonical.h frac/include/frac_n4_slab.h frac/include/frac_pass_h_tables.h frac/include/frac_sha256.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_native_runtime.o: frac/src/frac_native_runtime.cpp frac/include/frac_native_runtime.h frac/include/frac_cavity.h frac/include/frac_n4_slab.h frac/include/frac_sha256.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_compositor.o: frac/src/frac_compositor.cpp frac/include/frac_compositor.h frac/include/frac_cavity.h frac/include/frac_sha256.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_mmu_snap.o: frac/src/frac_mmu_snap.cpp frac/include/frac_mmu_snap.h frac/include/frac_cavity.h frac/include/frac_crypto128.h frac/include/frac_n4_slab.h frac/include/frac_sha256.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_gpu_probe.o: frac/src/frac_gpu_probe.cpp frac/include/frac_gpu_probe.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_softspace2.o: frac/src/frac_softspace2.cpp frac/include/frac_softspace2.h frac/include/frac_n4_slab.h frac/include/frac_merkle_canonical.h frac/include/frac_crypto128.h frac/include/frac_mmu_snap.h frac/include/frac_gpu_probe.h frac/include/frac_cavity.h frac/include/frac_sha256.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_main.o: frac/src/frac_main.cpp frac/include/frac_native_runtime.h frac/include/frac_cavity.h frac/include/frac_compositor.h frac/include/frac_crypto128.h frac/include/frac_mmu_snap.h frac/include/frac_n4_slab.h frac/include/frac_gpu_probe.h frac/include/frac_softspace2.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/frac_metal_cavity.o: frac/src/frac_metal_cavity.mm frac/include/frac_cavity.h frac/include/frac_pass_h_tables.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -fobjc-arc -c $< -o $@

$(ENGINE): $(COMMON_OBJS) $(METAL_OBJS)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(WORKLOAD_DIR)/hello_native: frac/workloads/hello_linux_elf.c | $(WORKLOAD_DIR)
	$(CC) $(CFLAGS) $< -o $@

$(WORKLOAD_DIR)/frac_cavity_probe: frac/workloads/frac_cavity_probe.c | $(WORKLOAD_DIR)
	$(CC) $(CFLAGS) $< -o $@

$(WORKLOAD_DIR)/legacy_llama2_native: frac/workloads/legacy_llama2_c.c | $(WORKLOAD_DIR)
	$(CC) $(CFLAGS) $< -o $@ -lm

$(RV32_BUILD_DIR)/frac_exec.o: frac/legacy/rv32_compat/src/frac_exec.cpp frac/legacy/rv32_compat/include/frac_rv32_spine.h | $(RV32_BUILD_DIR)
	$(CXX) $(CXXFLAGS) -Ifrac/legacy/rv32_compat/include -c $< -o $@

$(RV32_BUILD_DIR)/frac_kernel.o: frac/legacy/rv32_compat/src/frac_kernel.cpp frac/legacy/rv32_compat/include/frac_rv32_spine.h frac/legacy/rv32_compat/include/rv32ima_core_native.h | $(RV32_BUILD_DIR)
	$(CXX) $(CXXFLAGS) -Ifrac/legacy/rv32_compat/include -c $< -o $@

$(RV32_BUILD_DIR)/rv32ima_core_native.o: frac/legacy/rv32_compat/src/rv32ima_core_native.c frac/legacy/rv32_compat/include/rv32ima_core_native.h | $(RV32_BUILD_DIR)
	$(CC) -O3 -std=c11 -Wall -Wextra -Wno-unused-parameter -Ifrac/include -Ifrac/legacy/rv32_compat/include -c $< -o $@

$(RV32_LIB): $(RV32_COMPAT_OBJS)
	$(AR) rcs $@ $^

$(RV32_WORKLOAD_DIR)/frac_guest_probe.elf: $(RV32_SYSROOT_RT) frac/legacy/rv32_compat/workloads/frac_guest_probe.c | $(RV32_WORKLOAD_DIR)
	@if [ -n "$(RV_CLANG)" ] && "$(RV_CLANG)" --print-targets 2>/dev/null | grep -q riscv32; then \
		RES_INC="$$("$(RV_CLANG)" -print-resource-dir)/include"; \
		PATH="/opt/homebrew/opt/llvm/bin:$$PATH" "$(RV_CLANG)" --target=riscv32-unknown-linux-gnu -march=rv32ima -mabi=ilp32 -O2 -ffreestanding -fno-builtin -nostdlib -nostdinc -isystem "$(RV32_SYSROOT_INC)" -isystem "$$RES_INC" -fuse-ld=lld -mno-relax -static -Wl,-e,_start $(RV32_SYSROOT_RT) frac/legacy/rv32_compat/workloads/frac_guest_probe.c -o $@; \
	else \
		echo "riscv32 clang unavailable; skipping $@"; \
	fi

$(RV32_WORKLOAD_DIR)/frac_mem_guest.elf: $(RV32_SYSROOT_RT) frac/legacy/rv32_compat/workloads/frac_mem_guest.c | $(RV32_WORKLOAD_DIR)
	@if [ -n "$(RV_CLANG)" ] && "$(RV_CLANG)" --print-targets 2>/dev/null | grep -q riscv32; then \
		RES_INC="$$("$(RV_CLANG)" -print-resource-dir)/include"; \
		PATH="/opt/homebrew/opt/llvm/bin:$$PATH" "$(RV_CLANG)" --target=riscv32-unknown-linux-gnu -march=rv32ima -mabi=ilp32 -O2 -ffreestanding -fno-builtin -nostdlib -nostdinc -isystem "$(RV32_SYSROOT_INC)" -isystem "$$RES_INC" -fuse-ld=lld -mno-relax -static -Wl,-e,_start $(RV32_SYSROOT_RT) frac/legacy/rv32_compat/workloads/frac_mem_guest.c -o $@; \
	else \
		echo "riscv32 clang unavailable; skipping $@"; \
	fi

host: $(ENGINE)

workloads: $(NATIVE_WORKLOADS)

rv32-compat: $(RV32_LIB)

rv32-workloads: $(RV32_WORKLOAD_ELFS)

bench-metal: $(ENGINE)
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) bench-metal --pages 4096 --depth 128

mmu-snap: $(ENGINE)
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) mmu-snap --mib 16 --dirty 32

gpu-probe: $(ENGINE)
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) gpu-probe

bench-std: $(ENGINE)
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) bench-std

swarm: $(ENGINE)
	@mkdir -p receipts $(BUILD_DIR)
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) swarm --scouts 1000 --refine 50 --seed 2026 --save "$(CURDIR)/$(BUILD_DIR)/frac_os_policy.n4ss" --report "$(CURDIR)/receipts/FRAC-SWARM-LEDGER.json"
	python3 -c 'import json; d=json.load(open("receipts/FRAC-SWARM-LEDGER.json")); a=d["pure_softspace_audit"]; t3=d["tier3_scout_phase"]; t2=d["tier2_n5_refinement"]; assert a["io_audit_available"] and a["external_disk_bytes_delta"]==0 and a["pass_h_mac_errors"]==0 and a["rollback_memcmp_failures"]==0 and a["max_restore_abs_err"]==0.0 and a["history_unfold_to_mount_bit_exact"] and a["policy_roundtrip_verified"] and a["tamper_detected"]==a["tamper_attempts"] and a["tamper_attempts"]>0 and a["n3a_trit_verifications"]>=1050 and a["sha256_kat_pass"] and a["siphash128_kat_pass"] and a["hmac_sha256_kat_pass"] and a["mmu_transparent_snap_verified"] and a["hilbert_4096_kat_pass"] and a["zeckendorf_10e15_kat_pass"] and a["linux_3stage_boot_pass"] and a["incremental_merkle_parity_pass"] and a["kernel_userspace_merkle_parity_pass"] and a["ephemeral_cose_key"]; assert t3["rounds"]==1000 and t3["zero_copy_n2_readonly"] and t2["rounds"]==50 and t2["tentative_xor_commits"]==50 and t2["bit_exact_xor_unfolds"]==t2["unfolds"]; print("[FRAC v2.2 SWARM AUDIT PASS]", "scouts=1000", "refine=50", "disk=0B", "mac_err=0", "sip128=OK", "mmu=OK", "tamper={}/{}".format(a["tamper_detected"], a["tamper_attempts"]), "n3a={}".format(a["n3a_trit_verifications"]), "n5_unfolds={}".format(t2["bit_exact_xor_unfolds"]), "ku_parity=OK", "unfold=bit-exact", "sha256="+a["policy_sha256"][:16])'

demo: all
	@mkdir -p /tmp/frac-demo-run
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) demo --runtime-dir /tmp/frac-demo-run
	@rm -rf /tmp/frac-demo-run

verify: all
	OMARCHY_PATH="$(CURDIR)" $(ENGINE) verify --receipt "$(CURDIR)/receipts/FRAC-E2E-RECEIPT.json"

clean:
	rm -rf $(BUILD_DIR)/*.o $(ENGINE) $(RV32_LIB) $(RV32_BUILD_DIR) $(RV32_WORKLOAD_DIR) $(WORKLOAD_DIR) $(BUILD_DIR)/*.fracsnap $(BUILD_DIR)/*.ppm $(BUILD_DIR)/*.n4ss /tmp/frac-demo-run

.PHONY: laws
laws: laws/n4_pack.c laws/n4_pack.inc
	@set -eu; d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O3 -Ilaws laws/n4_pack.c -o "$$d/o3" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O0 -Ilaws laws/n4_pack.c -o "$$d/o0" -lm; \
	 cc -std=c11 -Wall -Wextra -Werror -ffp-contract=off -O2 -DGLEAN_TRUE -Ilaws laws/n4_pack.c -o "$$d/true" -lm; \
	 O3=$$("$$d/o3"); O0=$$("$$d/o0"); TR=$$("$$d/true" 2>"$$d/w.txt"); \
	 test "$$O3" = "$$O0" && test "$$O3" = "$$TR"; \
	 grep -Eq '^[0-9]+ numbers were asked for and 0 of them were wrong$$' "$$d/w.txt"; \
	 echo "$$O3"
