<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="frac/visuals/frac-lockup-dark.svg">
    <img src="frac/visuals/frac-lockup.svg" alt="frac" width="480">
  </picture>
</p>

# `frac` / native bare-metal linux for `softspace` (built on omarchy)

`frac` runs linux natively on bare-metal host cpu and gpu hardware (`x86_64` and `aarch64`) across an elastic **`softspace` / `softerspace`** reversible cavity manifold (`draft-lmtlssss-softspace-05`, extending `-02` submission `173840`), built on **[omarchy](https://omarchy.org)** (`omacom/omarchy`, mit).

`frac` performs **zero boolean gate simulation and zero cpu emulation**. native linux processes, physical memory pages, block storage, wayland scanout, and unmodified posix / transformer workloads execute at full bare-metal host speed directly over dynamically elastic `softspace` pass h cavities (`(1.000 x 10^15 B addressable)` sparse lattice alongside exact measured resident bytes). interior cavity state transitions $f_i : S \to S$ are bijective (`0` logical bits erased), confining mandatory landauer erasure ($k_B T \ln 2$ per bit) to the declared boundary cut $B$.

---

save a cavity session, load it again and check that a reversible overlay returns to the saved state. the [linux x86_64 verification record](receipts/FRAC-E2E-RECEIPT.json) covers the upstream v2.2 boot, checkpoint recovery and inference runs. the [current quattro snapshot check](frac/quattro-snapshot-check.md) records both macos results.

## architecture overview

1. **elastic bare-metal `softspace` cavity fabric (`frac/src/frac_cavity.cpp`, `frac/src/frac_metal_cavity.mm`):**
  - maps primary `4 KiB` ram pages bijectively onto the **`16 x 16 x 16` skilling 3d hilbert cube** (`4,096` sites per primary cube with unit manhattan step locality $|dx| + |dy| + |dz| = 1$, canonical non-adjacent 32-bit and 64-bit fibonacci zeckendorf indices, and $D_{12}$ dihedral vessel sectors) and extends on demand across a **`1,000,000,000,000,000` byte (`1.000 x 10^15 B addressable` / `244,140,625,000` page) sparse elastic manifold**.
  - dynamically sizes active gpu/cpu pass h `57.585`-bit particle buffers from live hardware capacity (`recommendedMaxWorkingSetSize` on metal, `cudaMemGetInfo` / host ram on linux) at full working-set scale, saturating `77,824` pages (`5,758,976` cavities = **`46,071,808` pass h particles**, `1,710.00 MiB` unified gpu working set) on apple m1 with `0` pass h decode errors, `0` ieee-754 restore errors, and `restore_abs_err = 0.0`.
  - seals state commitments using the `softspace` `"jolt.creature.v2\0"` domain-separated **eight-tier 4-ary sha-256 merkle tree** at fixed tier labels `(100, 94, 42, 33, 23, 18, 7, 1)` inside deterministic cbor (rfc 8949) and `COSE_Sign1` (rfc 9052) envelopes, enforcing all five fail-closed relying-party checks before execution or restore.

2. **firmware 3-stage saturation & bare-metal native execution (`default/limine/`, `default/initcpio/`, `frac/src/frac_native_runtime.cpp`):**
  - **three-stage bios/uefi boot (`I KHET.NU` -> `II MAAT.REN` -> `III IB.KA`):** integrates with limine (`default/limine/`) and early `mkinitcpio` initramfs (`default/initcpio/hooks/omarchy-softspace-bios`) to saturate full live gpu/cpu pass h particle capacity (`SATURATE`), prove `(1.000 x 10^15 B addressable)` 64-bit zeckendorf + 12-channel crt + merkle zero-drift post (`PROVE`), and sweep dyadic cavity volumes up to full saturation to settle at peak live throughput (`SETTLE`, `71.15M` cavities/s and `31.26 GB/s` on apple m1).
  - **zero-gate native binaries & reversible transformer depth (`frac boot`, `frac run`, `frac llm`):** executes unmodified native host binaries and native fp32 llama-2 transformer inference (`RoPE` + `RMSNorm` + multi-head causal self-attention with live `KV-Cache` + `SwiGLU`) directly over `softspace` cavity memory, supporting mid-inference kv-cache snapshots, speculative branch generation, and exact `0`-byte-delta reversible uncompute (`Aufhebung`). archival rv32ima netlist reference sources reside under `frac/legacy/rv32_compat/` outside the primary build and runtime.

3. **native linux kernel drivers & omarchy integration (`frac/kernel/softspace_cavity/`, `bin/frac`, `bin/omarchy-softspace`):**
  - ships native linux kernel modules **`softspace_cavity`** (`/dev/softspace0` character, `mmap`, `/proc/softspace_meminfo`, `/sys/class/softspace/softspace0/`, and `ioctl` reversible overlay driver backed by lazy `struct xarray` `4 KiB` cavity materialization across `10^15` b) and **`virtio_softspace`** (`0x5353` sparse reversible block device) with `Kconfig`, `Makefile`, and `dkms.conf`.
  - integrates `frac` (`bin/frac`, `bin/frac-omarchy-*`, and `omarchy softspace ...`) with omarchy's command router, hyprland window/environment rules (`frac/omarchy/hypr-softspace.lua`), event-driven quickshell status widget (`frac/omarchy/SoftspaceIndicator.qml`), and zero-drift system snapshots (`frac omarchy snapshot create|restore|list`).

---

## quick start

### 1. build bare-metal `frac` engine & native workloads

```bash
make all
```

### 2. run the full verification on your machine

`make verify` writes the measurements for your machine to [the verification record](receipts/FRAC-E2E-RECEIPT.json). it checks the address map, the three boot stages, a native linux session, posix execution, llama 2 inference and snapshot recovery.

the published linux x86_64 run reached 606,208 particles at boot. the cpu residency test ran 2,424,832 particles at depth 128 with openmp and avx2. it measured 389,654,600 reversible particle transitions per second. the inference test reversed 128 speculative tokens and restored the kv cache byte for byte.

on apple m1, the separate metal run reached 46,071,808 particles at boot and measured 3.015 × 10¹⁰ reversible particle transitions per second at depth 128.

```bash
make verify
```

### 3. run 3-stage bios saturation & bare-metal softspace session

```bash
./bin/frac boot --checkpoint-drill
./bin/frac mem
```

### 4. run bare-metal native llama-2 transformer with reversible kv-cache depth

```bash
./bin/frac llm --steps 48 --prompt "softspace" --depth 32
```

### 5. create & restore zero-drift omarchy softspace system snapshots

```bash
./bin/frac omarchy snapshot create pre-upgrade
./bin/frac omarchy snapshot restore pre-upgrade
./bin/frac bench-metal --pages 4096 --depth 128
```

### 6. build native linux kernel driver modules (on omarchy / arch linux host with `linux-headers`)

```bash
make -C frac/kernel/softspace_cavity modules
```

see [`REPORT.md`](REPORT.md) and [`receipts/FRAC-E2E-RECEIPT.json`](receipts/FRAC-E2E-RECEIPT.json) for observed hardware receipts and verification logs.

---

## visual system

<p align="center"><img src="themes/frac/backgrounds/0-construction.png" alt="The frac mark's construction sheet: the Gray-code seam of the cube in Schlegel view, with its dimensions and the fixed boundary cut" width="100%"></p>

the mark is the order-1 three-dimensional hilbert generator, the 3-bit reflected gray code `000 001 011 010 110 111 101 100`. its ends differ in one bit, so it closes into a hamiltonian cycle of the cube: the seam that splits the cube's surface into two congruent three-face halves. every parallel projection of that seam crosses itself, so it is drawn in schlegel perspective down its rotary-reflection axis from an eye √5 half-edges out, which sets the far face at exactly 1/φ² of the near. one rim edge, the hilbert closing edge `100–000`, is opened as the fixed boundary cut. fibonacci metrics govern every proportion: stroke 34, waist fillets 21 and 55, cut 55, width 377. the wordmark is drawn in the same stroke; its x-height is the mark's waist, and the `c` opens by the mark's cut.

- [`frac_mark.py`](frac/visuals/frac_mark.py), [`frac_lockup.py`](frac/visuals/frac_lockup.py) and [`frac_sheet.py`](frac/visuals/frac_sheet.py) in `frac/visuals/` regenerate the mark, `logo.svg` (and the path `default/splash/ui/Logo.qml` draws), and the construction sheet above from that geometry, byte for byte.
- the `frac` theme (`themes/frac/`) is a drafting sheet: vellum `#F6F4EE`, carbon ink `#0B0B0C`, pencil greys, and signal vermilion `#D13B27` kept for what is live, such as the focused window or a failed gate. its boot splash prints the lockup in ink.
- the boot splash draws the three bios stages (`I KHET.NU`, `II MAAT.REN`, `III IB.KA`) as a title block under the logo (`default/splash/ui/Stages.qml`), from the `FRAC-STAGE` lines in `/run/frac/boot-stages.log`. it shows only what each line measured, and the addressable ceiling only as a reference dimension, `(1.000 × 10¹⁵ B addressable)`, beside the resident bytes it bounds. a boot without frac draws the stock splash.

## upstream omarchy manual

`frac` preserves the complete upstream [omarchy](https://omarchy.org) distribution and manual under [`manual/`](manual/):

- [welcome to omarchy](manual/01-welcome-to-omarchy.md)
- [installing omarchy](manual/02-getting-started.md)
- [supported hardware & virtual machines](manual/03-omarchy-on.md)
- [mac support](manual/05-mac-support.md)
- [windows & workspaces](manual/08-navigation.md)
- [the top bar](manual/09-the-top-bar.md)
- [hotkeys](manual/10-hotkeys.md)
- [development tools](manual/31-development-tools.md)
- [ai agents](manual/32-ai.md)
- [the omarchy command](manual/33-omarchy-cli.md)
- [system snapshots](manual/48-system-snapshots.md)
- [security](manual/49-security.md)

## connected softspace stack

- **pulsar** (sovereign nested kinetic pod engine unifying hosted open-weight models and native innerface computation grounded in `aquarius 2.2.2` doi `10.5281/zenodo.25464866`, `v1.0.0`, doi `10.5281/zenodo.25465349`): `https://git.colony.technology/pulsar` · `https://github.com/aquariuslab/pulsar`
- **softspace** (`draft-lmtlssss-softspace-05`, doi `10.5281/zenodo.25464671`): `https://git.colony.technology/softspace`
- [**pbit**](https://git.colony.technology/pbit) shares one 237,600-byte slab across `N` petabit banks.
- **highwayman** (`draft-lmtlssss-highwayman-00`, `grp1` geometric round-point lateral line, doi `10.5281/zenodo.25464654`): `https://git.colony.technology/highwayman`
- **liquidlight** (`draft-lmtlssss-liquidlight-01`, display-observer optical transport, doi `10.5281/zenodo.25464699`): `https://git.colony.technology/liquidlight`
- **softshell** (outer language boundary membrane and `n3a = 0` shield, doi `10.5281/zenodo.25454108`): `https://git.colony.technology/softshell`
- **leanonme** (lean 4.35.0 formal specification spine `v1.1.0`, doi `10.5281/zenodo.25464635`): `https://git.colony.technology/leanonme`
- **denserender** (native `softspace` resolution-unbounded gpu render engine): `https://git.colony.technology/denserender`
- **minefield** (shared-state cooperative consensus ring): `https://git.colony.technology/minefield`
- **pricklypair** (keyless physical boundary authority): `https://git.colony.technology/pricklypair`
- **httpc** (conjugate state transfer): `https://git.colony.technology/httpc`
- **speedrunpapi** (local universal verification engine in `softspace`): `https://git.colony.technology/speedrunpapi`

## license

`frac` and omarchy are released under the [mit license](LICENSE). linux kernel driver sources under `frac/kernel/softspace_cavity/` are dual-licensed (`MIT OR GPL-2.0-only`) for linux kernel module compatibility.
