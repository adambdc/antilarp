#!/usr/bin/env python3
"""verify_dedupe.py: the proof command recorded in sample-ledger.jsonl (ll-0001).

Builds 1,204 rows of which 24 are repeats, removes the repeats, and requires every
distinct row to survive once, in its original order. The output is deterministic, so
anyone can compare its hash with the recorded one:

    python3 examples/verify_dedupe.py | shasum -a 256
"""
import sys


def dedupe(rows: list[str]) -> list[str]:
    return list(dict.fromkeys(rows))


def main() -> int:
    unique = [f"{i},{i * i}" for i in range(1180, 0, -1)]   # descending: sorting would show
    rows = unique[:600] + unique[:24] + unique[600:]
    result = dedupe(rows)
    print(f"{len(rows)} rows in, {len(result)} rows out")
    print(f"every distinct row kept once, in order: {result == unique}")
    return 0 if len(rows) == 1204 and result == unique else 1


if __name__ == "__main__":
    sys.exit(main())
