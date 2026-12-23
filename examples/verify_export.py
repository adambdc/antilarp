#!/usr/bin/env python3
"""verify_export.py: the proof command recorded in sample-ledger.jsonl (ll-0005).

Writes 200 small exports, re-reads each one, and compares it with its source by
SHA-256. Then it corrupts one export and requires the same check to catch it. The
output is deterministic, so anyone can compare its hash with the recorded one:

    python3 examples/verify_export.py | shasum -a 256
"""
import hashlib
import sys
import tempfile
from pathlib import Path


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def drifted(sources: list[bytes], folder: Path) -> list[int]:
    return [i for i, src in enumerate(sources)
            if sha((folder / f"{i}.csv").read_bytes()) != sha(src)]


def main() -> int:
    sources = [f"id,value\n{i},{i * i}\n".encode() for i in range(200)]
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        for i, src in enumerate(sources):
            (folder / f"{i}.csv").write_bytes(src)
        clean = drifted(sources, folder)
        (folder / "7.csv").write_bytes(b"id,value\n7,50\n")
        caught = drifted(sources, folder)
    print(f"{len(sources) - len(clean)}/{len(sources)} exports match their source")
    print(f"injected drift caught in export {caught}")
    return 0 if clean == [] and caught == [7] else 1


if __name__ == "__main__":
    sys.exit(main())
