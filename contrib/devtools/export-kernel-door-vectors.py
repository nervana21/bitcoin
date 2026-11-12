#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Export tip-door recordings into a kernel-door-vectors/ tree.

Copies checked-in dump JSON byte-for-byte (no row re-encoding) and writes
MANIFEST.json with a Core git pin plus per-file sha256 digests.

See doc/kernel-door-vectors.md and doc/design/kernel-door-vectors-inventory.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA_VERSION = 1

# Explicit allowlist only. Do not glob.
SURFACES: list[dict[str, str]] = [
    {
        "name": "accept_header.json",
        "source": "src/test/data/kernel_door_vectors/accept_header.json",
        "domain": "consensus",
        "provenance": "btck-accept-header-dump",
    },
    {
        "name": "validate_block.json",
        "source": "src/test/data/kernel_door_vectors/validate_block.json",
        "domain": "consensus",
        "provenance": "btck-validate-block-dump",
    },
    {
        "name": "process_new_block.json",
        "source": "src/test/data/kernel_door_vectors/process_new_block.json",
        "domain": "consensus",
        "provenance": "btck-process-new-block-dump",
    },
    {
        "name": "check_tx_at_tip.json",
        "source": "src/test/data/kernel_door_vectors/check_tx_at_tip.json",
        "domain": "consensus",
        "provenance": "btck-check-tx-at-tip-dump",
    },
]

README_TEXT = """# kernel-door-vectors

Versioned export of Bitcoin Core tip-door recordings (`btck_*`). Core is the
writer; consumers pin a Core Ideal tip commit from `MANIFEST.json` and match
full observations (not accept-bit alone).

## Layout

- `MANIFEST.json` — `schema_version`, `core_commit`, `core_describe`, per-file
  `sha256`
- `accept_header.json` — `btck_accept_header` cases
- `validate_block.json` — `btck_chainstate_manager_validate_block` cases
- `process_new_block.json` — `btck_process_new_block` cases
- `check_tx_at_tip.json` — `btck_check_tx_at_tip` cases

See `doc/kernel-door-vectors.md` and
`doc/design/kernel-door-vectors-inventory.md`.

## Consume (smoke)

```python
import json
from pathlib import Path

root = Path("kernel-door-vectors")
manifest = json.loads((root / "MANIFEST.json").read_text())
assert manifest["schema_version"] == 1
print(len(json.loads((root / "accept_header.json").read_text())["cases"]))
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

Refresh dump sources (Ideal tip build):

```bash
KERNEL_DOOR_VECTORS_DUMP=src/test/data/kernel_door_vectors \\
  ./build/bin/test_kernel --run_test=kernel_door_vectors_accept_header_dump
```
"""


def repo_root_from_script() -> Path:
    return Path(__file__).resolve().parents[2]


def git_output(source_dir: Path, *args: str) -> str:
    try:
        out = subprocess.check_output(
            ["git", *args],
            cwd=source_dir,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return ""
    return out.strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def export(source_dir: Path, output_dir: Path, *, quiet: bool = False) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    file_entries: list[dict[str, str | int]] = []
    for surface in SURFACES:
        src = source_dir / surface["source"]
        if not src.is_file():
            raise SystemExit(f"missing source file: {src}")
        dest = output_dir / surface["name"]
        shutil.copyfile(src, dest)
        digest = sha256_file(dest)
        if digest != sha256_file(src):
            raise SystemExit(f"copy digest mismatch for {surface['name']}")
        file_entries.append(
            {
                "path": surface["name"],
                "sha256": digest,
                "domain": surface["domain"],
                "provenance": surface["provenance"],
                "source": surface["source"],
                "size": dest.stat().st_size,
            }
        )

    core_commit = git_output(source_dir, "rev-parse", "HEAD")
    core_describe = git_output(source_dir, "describe", "--always", "--dirty")
    if not core_commit:
        core_commit = "unknown"
    if not core_describe:
        core_describe = core_commit

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "core_commit": core_commit,
        "core_describe": core_describe,
        "files": file_entries,
    }
    (output_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    (output_dir / "README.md").write_text(README_TEXT, encoding="utf-8")

    if not quiet:
        print(f"Wrote {len(file_entries)} door files + MANIFEST to {output_dir}")


def check(source_dir: Path) -> None:
    expected_names = [s["name"] for s in SURFACES]
    with tempfile.TemporaryDirectory(prefix="kernel-door-vectors-check-") as tmp:
        out = Path(tmp)
        export(source_dir, out, quiet=True)
        manifest_path = out / "MANIFEST.json"
        if not manifest_path.is_file():
            raise SystemExit("check failed: MANIFEST.json missing after export")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("schema_version") != SCHEMA_VERSION:
            raise SystemExit(
                f"check failed: schema_version {manifest.get('schema_version')!r} "
                f"!= {SCHEMA_VERSION}"
            )
        files = manifest.get("files")
        if not isinstance(files, list):
            raise SystemExit("check failed: MANIFEST files is not a list")
        got_names = [entry.get("path") for entry in files]
        if got_names != expected_names:
            raise SystemExit(
                f"check failed: MANIFEST paths {got_names} != allowlist {expected_names}"
            )
        for surface, entry in zip(SURFACES, files):
            src = source_dir / surface["source"]
            src_digest = sha256_file(src)
            man_digest = entry.get("sha256")
            if man_digest != src_digest:
                raise SystemExit(
                    f"check failed: {surface['name']} MANIFEST sha256 {man_digest} "
                    f"!= source {src_digest}"
                )
            exported = out / surface["name"]
            if sha256_file(exported) != src_digest:
                raise SystemExit(f"check failed: exported bytes diverge for {surface['name']}")
    print(
        f"kernel-door-vectors check OK ({len(SURFACES)} files, "
        f"schema_version {SCHEMA_VERSION})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export tip-door kernel-door-vectors (copy + MANIFEST).",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Bitcoin Core source root (default: repository containing this script)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Destination directory (created if missing); required unless --check",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Self-check: temp export digests must match dump sources",
    )
    args = parser.parse_args(argv)

    source_dir = (args.source_dir or repo_root_from_script()).resolve()
    if not (source_dir / "src" / "kernel" / "bitcoinkernel.h").is_file():
        print(f"error: not a Core source tree: {source_dir}", file=sys.stderr)
        return 1

    if args.check:
        check(source_dir)
        return 0

    if args.output_dir is None:
        print("error: --output-dir is required unless --check", file=sys.stderr)
        return 1

    export(source_dir, args.output_dir.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
