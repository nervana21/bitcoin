# Handoff: kernel-door-vectors (Ideal tip)

**Updated:** 2026-11-07
**Branch:** Ideal tip with `btck_accept_header` (local example: `36766-ki`).
**Status:** Dump/export for all four tip doors v0 (`accept_header`, `validate_block`, `process_new_block`, `check_tx_at_tip`).

Owner docs:

| Fact | File |
|------|------|
| Goals, phases, success criteria | [`kernel-door-vectors-plan.md`](./kernel-door-vectors-plan.md) |
| Door schemas / observation spelling | [`kernel-door-vectors-inventory.md`](./kernel-door-vectors-inventory.md) |
| Public consume note | [`../kernel-door-vectors.md`](../kernel-door-vectors.md) |
| Exporter | [`../../contrib/devtools/export-kernel-door-vectors.py`](../../contrib/devtools/export-kernel-door-vectors.py) |

No consumer-specific harness in this repository. No soft known-fail list.
Separate from `all-core-vectors` (UniValue quartet).

## Export

```bash
# After dump refreshed src/test/data/kernel_door_vectors/:
./contrib/devtools/export-kernel-door-vectors.py --output-dir /tmp/kernel-door-vectors
git rev-parse HEAD   # pin tip; do not trust chat hashes
```

Or:

```bash
cmake --build build --target kernel-door-vectors
# expected: ${build}/kernel-door-vectors/
```

Self-check:

```bash
./contrib/devtools/export-kernel-door-vectors.py --check
```

## Regenerate dump (Ideal tip build)

```bash
cmake --build build -j"$(sysctl -n hw.ncpu)" --target test_kernel
KERNEL_DOOR_VECTORS_DUMP="$PWD/src/test/data/kernel_door_vectors" \
  ./build/bin/test_kernel \
    --run_test=kernel_door_vectors_accept_header_dump \
    --run_test=kernel_door_vectors_validate_block_dump \
    --run_test=kernel_door_vectors_process_new_block_dump \
    --run_test=kernel_door_vectors_check_tx_at_tip_dump
```

Then re-export and retarget consumers.

## Not next here

- Folding into `all-core-vectors`
- Cap’n Proto graders

## Denser VALID `check_tx_at_tip`

Unblocked: dump case `funded_spend_valid` warms corpus blocks until the first spending block, then observes `CheckTxAtTip` on that spend at the prior tip. Sus script-complete ConnectBlock / tip UTXO (C-029/C-030) is the consumer depth.
