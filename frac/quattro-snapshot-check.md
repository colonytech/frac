# quattro snapshot check

on apple m6 running macos arm64, the `quattro` source at `d4046c553962d68a80433d36250bcb614c58581b` built its native host engine and workloads. `make mmu-snap` changed and restored a 16 mib process arena. the check recorded 32 hardware write faults and zero restored-byte mismatches.

```sh
make host workloads
make mmu-snap
```

the separate file snapshot command created a 4,582-byte snapshot for a test session with 4,096 resident bytes. the restore command returned a verification error on that file.

```sh
trial=$(mktemp -d)
./bin/frac snapshot "$trial/trial.fracsnap" --cmd 'printf frac-snapshot-test'
./bin/frac restore "$trial/trial.fracsnap"
```

for the upstream v2.2 boot and recovery run on linux x86_64, see the [upstream verification report](../REPORT.md) and [run receipt](../receipts/FRAC-E2E-RECEIPT.json).
