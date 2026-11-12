# kernel-door-vectors

Versioned export of Bitcoin Core tip-door recordings (`btck_*`). Core is the
writer; consumers pin a Core Ideal tip commit from `MANIFEST.json` and match
**full** observations (not accept-bit alone).

This is separate from [`all-core-vectors.md`](./all-core-vectors.md) (UniValue
consensus corpora).

## Layout

- `MANIFEST.json` — `schema_version`, `core_commit`, `core_describe`, per-file
  `sha256`
- `accept_header.json`, `validate_block.json`, `process_new_block.json`,
  `check_tx_at_tip.json` — door cases (see
  [`design/kernel-door-vectors-inventory.md`](./design/kernel-door-vectors-inventory.md))

## Consume (smoke)

```python
import json
from pathlib import Path

root = Path("kernel-door-vectors")
manifest = json.loads((root / "MANIFEST.json").read_text())
assert manifest["schema_version"] == 1
cases = json.loads((root / "accept_header.json").read_text())["cases"]
print(len(cases))
```

Independent implementations should fail CI if any covered case diverges.
There is no soft allowlist of known failures in this export.

## Regenerate

```bash
cmake --build build --target kernel-door-vectors
# or:
./contrib/devtools/export-kernel-door-vectors.py --output-dir /path/to/kernel-door-vectors
./contrib/devtools/export-kernel-door-vectors.py --check
```
