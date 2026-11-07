# Inventory: kernel-door-vectors

**Updated:** 2026-11-07
**Tip vocabulary:** Ideal `btck_*` names (`btck_accept_header`, …). MAJOR=0
aliases (`btck_chainstate_manager_process_block_header`, …) are transitional.

## Observation spelling (all doors)

| Field | Type | Meaning |
|-------|------|---------|
| `accept` | bool | Convenience: `mode == VALID` |
| `mode` | string | `VALID` / `INVALID` / `INTERNAL_ERROR` (`btck_ValidationMode`) |
| `result` | string | Door-specific result enum name (`UNSET`, `TIME_FUTURE`, …) |
| `reject_reason` | string | Opaque reject string from state (may be empty) |
| `tip_height` | int | Active tip height after the call (header tip for `accept_header`) |
| `tip_hash_hex` | string | Tip block hash, 32-byte little-endian hex (internal byte order as `ToBytes`) |

No soft allowlist. Consumers must match every field on covered rows.

## Door: `accept_header` (v0)

| Item | Value |
|------|-------|
| Tip C | `btck_accept_header` |
| Input | 80-byte block header (`header_hex`) |
| Network | `regtest` |
| Context | optional `clock_seconds` (`btck_chainstate_manager_set_clock_time`); optional `warmup_headers_hex` accepted before the case |
| Mutates | Header index / best-header tip; no UTXO write |
| Result enum | `btck_BlockValidationResult` names |

### `accept_header.json` shape

```json
{
  "schema_version": 1,
  "door": "accept_header",
  "network": "regtest",
  "cases": [
    {
      "id": "stable_id",
      "comment": "human note",
      "context": {
        "clock_seconds": null,
        "warmup_headers_hex": []
      },
      "header_hex": "…160 hex chars…",
      "observation": {
        "accept": true,
        "mode": "VALID",
        "result": "UNSET",
        "reject_reason": "",
        "tip_height": 0,
        "tip_hash_hex": "…"
      }
    }
  ]
}
```

### v0 seed cases (dump owns expected observations)

1. `regtest_h0_ok` — first regtest header from `REGTEST_BLOCK_DATA[0]`, clock far future → VALID / UNSET.
2. `regtest_h0_time_future` — same header, clock 3h before header timestamp → INVALID / TIME_FUTURE.
3. `missing_prev` — regtest h1 without warming h0 → INVALID / MISSING_PREV.
4. `regtest_h0_then_h1_ok` — warmup h0, then h1 → VALID; tip advances.

## Door: `validate_block` (v0)

| Item | Value |
|------|-------|
| Tip C | `btck_chainstate_manager_validate_block` |
| Input | full block bytes (`block_hex`) |
| Network | `regtest` |
| Context | `clock_seconds`; `warmup_headers_hex` (AcceptHeader before validate); `coins` (spent coin list; v0 dump uses `[]`) |
| Mutates | None (no UTXO write). Tip fields reflect header tip after warmup. |
| Dual-channel | `return_ok` (C int == 0) must equal `accept` (`mode == VALID`) |

### `validate_block.json` shape

```json
{
  "schema_version": 1,
  "door": "validate_block",
  "network": "regtest",
  "cases": [
    {
      "id": "stable_id",
      "comment": "human note",
      "context": {
        "clock_seconds": 4294967295,
        "warmup_headers_hex": ["…"],
        "coins": []
      },
      "block_hex": "…",
      "observation": {
        "return_ok": true,
        "accept": true,
        "mode": "VALID",
        "result": "UNSET",
        "reject_reason": "",
        "tip_height": 1,
        "tip_hash_hex": "…"
      }
    }
  ]
}
```

### v0 seed cases

1. `regtest_b0_coinbase_ok` — first regtest block, empty coins → VALID / UNSET / `return_ok` true.
2. `regtest_spend_empty_coins` — first spending block in corpus, empty coins → INVALID / CONSENSUS / `return_ok` false.

## Later doors (stubs)

| Door | Tip C | Status |
|------|-------|--------|
| `process_new_block` | `btck_process_new_block` | inventory later |
| `check_tx_at_tip` | `btck_check_tx_at_tip` | inventory later |
