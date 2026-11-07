# Plan: kernel-door-vectors export

**Status:** local working plan (Ideal tip). Not an upstream commitment.
**Updated:** 2026-11-07

## Goal

Bitcoin Core’s `libbitcoinkernel` `btck_*` doors are the live consensus
oracle. Independent implementations should **consume** portable recordings
of those doors (bytes in, full observation out), not invent expected
verdicts offline.

Ship a **versioned export** of tip-door cases so libraries can pin a Core
Ideal tip commit and fail CI when a covered door diverges.

This plan is the **door hose**. It is separate from
[`all-core-vectors-plan.md`](./all-core-vectors-plan.md) (UniValue JSON
corpora). Do not fold door fixtures into the quartet allowlist.

## Non-goals (v0)

- Replacing live `btck_*` re-grade (dump is the CI pin; live re-run is optional later)
- Cap’n Proto / `interfaces::Chain` as a grader
- Soft allowlists of known-fail door rows
- Mempool, policy, P2P, baked mainnet assumevalid
- Dumping all four doors on day one (v0 = `accept_header` only)

## Product shape (v0)

```text
kernel-door-vectors/
  MANIFEST.json          # schema_version, core_commit, core_describe, per-file sha256
  accept_header.json     # cases: context + header bytes + expected observation
  README.md
```

### Generator

Core is the writer:

1. A dump path (Boost test or cmake-driven) boots a minimal regtest
   `ChainstateManager`, calls `btck_accept_header`, and writes
   `accept_header.json`.
2. `export-kernel-door-vectors.py` copies checked-in dump sources under
   `src/test/data/kernel_door_vectors/` into the export tree and writes
   `MANIFEST.json` (same packaging shape as all-core-vectors).
3. Offline, reproducible from a clean Ideal tip build. No network.

### Schema rules

- Stable top-level `MANIFEST.json` with `schema_version` (1), `core_commit`,
  `core_describe`, and per-file sha256.
- Observation spelling is full: `accept`, `mode`, `result`, `reject_reason`,
  `tip_height`, `tip_hash_hex` (as the door defines). Accept-bit alone is
  incomplete.
- Dual-channel: when Core returns both a success int and a state object,
  consumers must assert agreement (later doors).

## Phased work

### Phase 0 — Inventory

[`kernel-door-vectors-inventory.md`](./kernel-door-vectors-inventory.md):
per-door inputs, chainstate context, observation fields. v0 fills
`accept_header` only; other doors are stubs for later slices.

### Phase 1 — Dump + export (this tip)

- Dump `accept_header` cases via `btck_accept_header`.
- Check in under `src/test/data/kernel_door_vectors/`.
- Python export + CMake target `kernel-door-vectors` + `--check`.

### Phase 2+ — More doors

`validate_block`, `process_new_block`, `check_tx_at_tip` — each hose
inventory + dump first, then consumers raise floors.

## Success criteria

1. Export digests match sources (`--check`).
2. An independent consumer pins the export and fails CI if a covered
   `accept_header` row diverges on full observation.
