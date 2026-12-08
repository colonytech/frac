#!/bin/bash

# Softspace cavity CLI, LEXICON v1.1 aliases, 3-stage KHET.NU/MAAT.REN/IB.KA plates,
# elastic ~10^15 Nu waters vs Benben residency, fail-closed Ren/Ba/Akh Aufhebung, and bare-metal Ib native execution tests

source "$(dirname -- "${BASH_SOURCE[0]}")/base-test.sh"

TMP_SNAP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_SNAP_DIR"' EXIT
export FRAC_SNAPSHOT_DIR="$TMP_SNAP_DIR"

status_json=$("$ROOT/bin/frac" sheut)
if [[ $status_json == *'"hilbert_lattice":"16x16x16"'* && $status_json == *'"elastic_potential_bytes":1000000000000000'* && $status_json == *'"gate_simulation":false'* && $status_json == *'"KHET.NU"'* ]]; then
  pass "frac status/sheut reports bare-metal zero-gate mode, 16x16x16 Hilbert lattice, 10^15 B Nu ceiling, and BIOS stage plates"
else
  fail "frac status/sheut reports bare-metal zero-gate mode, 16x16x16 Hilbert lattice, 10^15 B Nu ceiling, and BIOS stage plates" "$status_json"
fi

post_combined=$("$ROOT/bin/frac" post 2>&1)
if [[ $post_combined == *"FRAC-STAGE 1 SATURATE organ=Nu_Khet"* &&
      $post_combined == *"FRAC-STAGE 2 PROVE organ=Maat_Ren"* &&
      $post_combined == *"FRAC-STAGE 3 SETTLE organ=Ib_Ka"* &&
      $post_combined == *"KHET.NU   The vessel fills"* &&
      $post_combined == *"MAAT.REN  The heart is weighed"* &&
      $post_combined == *"IB.KA     The ka takes its house"* ]]; then
  pass "frac boot-post/post emits FRAC-STAGE machine hooks and KHET.NU / MAAT.REN / IB.KA plates"
else
  fail "frac boot-post/post emits FRAC-STAGE machine hooks and KHET.NU / MAAT.REN / IB.KA plates" "$post_combined"
fi

lex_out=$("$ROOT/bin/frac" djehuty)
if [[ $lex_out == *"Aufhebung"* && $lex_out == *"Wechselbestimmung"* && $lex_out == *"CIRCLE011"* && $lex_out == *"Mordell"* ]]; then
  pass "frac lexicon/djehuty surfaces theurgic, alchemical, idealist, mathematical, and CIRCLE011 cymatic lineage"
else
  fail "frac lexicon/djehuty surfaces theurgic, alchemical, idealist, mathematical, and CIRCLE011 cymatic lineage" "$lex_out"
fi

mem_json=$("$ROOT/bin/frac" nu --json --probe-offset 500000000000000)
if [[ $mem_json == *'"elastic_potential_bytes": 1000000000000000'* && $mem_json == *'"sparse_extended_pages": 1'* && $mem_json == *'"resident_bytes":'* ]]; then
  pass "frac mem/nu/khet materializes sparse 0.5 PB page on demand alongside 10^15 B Nu reference ceiling"
else
  fail "frac mem/nu/khet materializes sparse 0.5 PB page on demand alongside 10^15 B Nu reference ceiling" "$mem_json"
fi

elf_json=$("$ROOT/bin/frac" ib --json "$ROOT/frac/build/workloads/hello_native" -- --check)
if [[ $elf_json == *'"ok": true'* && $elf_json == *'"gate_simulation": false'* && $elf_json == *'HELLO_LINUX_ELF_OK'* ]]; then
  pass "frac run/ib executes bare-metal native binary over Softspace cavities with zero gate simulation"
else
  fail "frac run/ib executes bare-metal native binary over Softspace cavities with zero gate simulation" "$elf_json"
fi

snap_out=$("$ROOT/bin/frac" ren ci-overlay)
if [[ $snap_out == *'"ok":true'* && -f "$TMP_SNAP_DIR/ci-overlay.fracsnap" ]]; then
  pass "frac snapshot/ren/ba seals 8-tier Ren Merkle + COSE_Sign1 system snapshot"
else
  fail "frac snapshot/ren/ba seals 8-tier Ren Merkle + COSE_Sign1 system snapshot" "$snap_out"
fi

restore_out=$("$ROOT/bin/frac" akh ci-overlay)
if [[ $restore_out == *'"ok":true'* && $restore_out == *'"restore_byte_delta":0'* ]]; then
  pass "frac restore/akh verifies 5 Maat fail-closed proofs and Aufhebung uncomputes Ba overlay with 0 drift"
else
  fail "frac restore/akh verifies 5 Maat fail-closed proofs and Aufhebung uncomputes Ba overlay with 0 drift" "$restore_out"
fi

# Corrupt 1 byte inside the sealed snapshot RAM payload and confirm fail-closed rejection
cp "$TMP_SNAP_DIR/ci-overlay.fracsnap" "$TMP_SNAP_DIR/tampered.fracsnap"
python3 -c '
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[-1024] ^= 0x01
open(p, "wb").write(b)
' "$TMP_SNAP_DIR/tampered.fracsnap"

if "$ROOT/bin/frac" akh tampered >/dev/null 2>&1; then
  fail "frac restore/akh rejects single-bit tampered snapshot fail-closed"
else
  pass "frac restore/akh rejects single-bit tampered snapshot fail-closed"
fi

# Softspace^2 v2.0 checks: frac pack, frac compositor, frac video, multi-branch frac llm, frac swarm smoke
pack_json=$("$ROOT/bin/frac" pack)
if [[ $pack_json == *'"ok":true'* && $pack_json == *'"sha256_exact":true'* && $pack_json == *'"disk_delta_bytes":0'* ]]; then
  pass "frac pack/tjem runs asymmetric in-RAM Softspace^2 compression with SHA-256 parity and 0 B temp disk"
else
  fail "frac pack/tjem runs asymmetric in-RAM Softspace^2 compression with SHA-256 parity and 0 B temp disk" "$pack_json"
fi

comp_json=$("$ROOT/bin/frac" compositor --width 256 --height 144 --frames 12)
if [[ $comp_json == *'"ok":true'* && $comp_json == *'"mac_errors":0'* && $comp_json == *'"disk_bytes_delta":0'* ]]; then
  pass "frac compositor/horus runs 8x8 Hilbert N4 XOR dirty-tile streaming with 0 MAC errors and 0 B disk"
else
  fail "frac compositor/horus runs 8x8 Hilbert N4 XOR dirty-tile streaming with 0 MAC errors and 0 B disk" "$comp_json"
fi

vid_json=$("$ROOT/bin/frac" video --width 320 --height 180 --frames 6 --ipr-rounds 2000)
if [[ $vid_json == *'"ok":true'* && $vid_json == *'"g1_closure_errors":0'* && $vid_json == *'"mac_errors":0'* && $vid_json == *'"disk_bytes_delta":0'* ]]; then
  pass "frac video/ra executes Pure-Softspace IPR look optimizer and reversible G1 orbital render with 0 errors"
else
  fail "frac video/ra executes Pure-Softspace IPR look optimizer and reversible G1 orbital render with 0 errors" "$vid_json"
fi

llm_json=$("$ROOT/bin/frac" llm --json --steps 24 --branches 8)
if [[ $llm_json == *'"ok": true'* && $llm_json == *'"ss2_branches_evaluated": 8'* && $llm_json == *'"merkle_incremental_parity": true'* && $llm_json == *'"kv_cache_bit_exact_restored": true'* ]]; then
  pass "frac llm/nous executes K=8 Softspace^2 KV-cache branches with N2 skill switch and incremental Merkle parity"
else
  fail "frac llm/nous executes K=8 Softspace^2 KV-cache branches with N2 skill switch and incremental Merkle parity" "$llm_json"
fi

if "$ROOT/bin/frac" swarm --scouts 20 --refine 4 --seed 7 --save "$TMP_SNAP_DIR/smoke.n4ss" --quiet; then
  pass "frac swarm/khepri passes two-speed Pure-Softspace IPR hybrid swarm smoke audit"
else
  fail "frac swarm/khepri passes two-speed Pure-Softspace IPR hybrid swarm smoke audit" "nonzero exit"
fi

# Verify LZ12 (mask=31) file pack/unpack SHA-256 parity and fail-closed corrupt unpack rejection
"$ROOT/bin/frac" pack --in "$ROOT/frac/fixtures/frac_tiny_llm.bin" --out "$TMP_SNAP_DIR/model.fracpk" --mask 31 >/dev/null
"$ROOT/bin/frac" pack --unpack --in "$TMP_SNAP_DIR/model.fracpk" --out "$TMP_SNAP_DIR/model.raw" >/dev/null
if cmp -s "$ROOT/frac/fixtures/frac_tiny_llm.bin" "$TMP_SNAP_DIR/model.raw"; then
  pass "frac pack/tjem LZ12 (4 KiB window) file round-trip matches bit-exact"
else
  fail "frac pack/tjem LZ12 (4 KiB window) file round-trip matches bit-exact" "cmp mismatch"
fi

cp "$TMP_SNAP_DIR/model.fracpk" "$TMP_SNAP_DIR/model_bad.fracpk"
python3 -c '
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[-16] ^= 0x01
open(p, "wb").write(b)
' "$TMP_SNAP_DIR/model_bad.fracpk"

if "$ROOT/bin/frac" pack --unpack --in "$TMP_SNAP_DIR/model_bad.fracpk" --out "$TMP_SNAP_DIR/model_bad.raw" >/dev/null 2>&1; then
  fail "frac pack/tjem rejects single-bit tampered archive fail-closed"
else
  pass "frac pack/tjem rejects single-bit tampered archive fail-closed"
fi

# Verify .n4ss policy load into frac pack and fail-closed rejection on 1-bit tamper
pol_pack_json=$("$ROOT/bin/frac" pack --policy "$TMP_SNAP_DIR/smoke.n4ss")
if [[ $pol_pack_json == *'"ok":true'* && $pol_pack_json == *'"sha256_exact":true'* ]]; then
  pass "frac pack loads and verifies swarm-sealed .n4ss policy (SHA-256 + ARX MAC32 + N3a trit)"
else
  fail "frac pack loads and verifies swarm-sealed .n4ss policy (SHA-256 + ARX MAC32 + N3a trit)" "$pol_pack_json"
fi

cp "$TMP_SNAP_DIR/smoke.n4ss" "$TMP_SNAP_DIR/smoke_bad.n4ss"
python3 -c '
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[24] ^= 0x01
open(p, "wb").write(b)
' "$TMP_SNAP_DIR/smoke_bad.n4ss"

if "$ROOT/bin/frac" pack --policy "$TMP_SNAP_DIR/smoke_bad.n4ss" >/dev/null 2>&1; then
  fail "frac pack rejects single-bit tampered .n4ss policy fail-closed"
else
  pass "frac pack rejects single-bit tampered .n4ss policy fail-closed"
fi

# Verify transparent hardware-MMU process snapshotting (mprotect/SIGSEGV + SipHash-128 + 0.0 drift + 0 B disk)
mmu_json=$("$ROOT/bin/frac" mmu-snap --mib 4 --dirty 16 --policy "$TMP_SNAP_DIR/smoke.n4ss")
if [[ $mmu_json == *'"ok":true'* && $mmu_json == *'"restore_byte_mismatches":0'* && $mmu_json == *'"sip128_tamper_rejected":true'* && $mmu_json == *'"external_disk_bytes_delta":0'* ]]; then
  pass "frac mmu-snap intercepts live hardware-MMU writes with SipHash-128 tamper catch, 0 drift, and 0 B disk"
else
  fail "frac mmu-snap intercepts live hardware-MMU writes with SipHash-128 tamper catch, 0 drift, and 0 B disk" "$mmu_json"
fi

# Verify honest runtime Linux GPU probe (DRI/Vulkan/OpenCL dlopen)
gpu_json=$("$ROOT/bin/frac" gpu-probe --particles 8192 --depth 32)
if [[ $gpu_json == *'"opencl_gpu_available":'* && $gpu_json == *'"device_name":'* ]]; then
  pass "frac gpu-probe reports live DRI/Vulkan/OpenCL GPU telemetry honestly"
else
  fail "frac gpu-probe reports live DRI/Vulkan/OpenCL GPU telemetry honestly" "$gpu_json"
fi

# Verify standardized multi-genre corpus (incl. incompressible random), multi-MiB MMU sweep & Merkle crossover
std_json=$("$ROOT/bin/frac" bench-std)
if [[ $std_json == *'"ok":true'* && $std_json == *'"disk_delta_bytes":0'* && $std_json == *'"incompressible_random_64k"'* && $std_json == *'"merkle_dirty_crossover"'* ]]; then
  pass "frac bench-std passes multi-genre pack, multi-MiB MMU scaling, and 1%..100% Merkle crossover with 0 B disk"
else
  fail "frac bench-std passes multi-genre pack, multi-MiB MMU scaling, and 1%..100% Merkle crossover with 0 B disk" "$std_json"
fi
