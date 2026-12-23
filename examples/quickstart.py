#!/usr/bin/env python3
"""quickstart.py: one rejected claim, one rollback, one accepted claim.

    python3 examples/quickstart.py

Runs the real CLI and the real git snapshot in a throwaway repository. Exits non-zero
if any step behaves differently from what the README shows.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

ORIGINAL = "def dedupe(rows):\n    return rows\n"
BAD_FIX = "def dedupe(rows):\n    return sorted(set(rows))\n"
GOOD_FIX = "def dedupe(rows):\n    return list(dict.fromkeys(rows))\n"
CHECK = ("from dedupe import dedupe\n"
         "assert dedupe(['b', 'a', 'b']) == ['b', 'a']\n"
         "print('duplicates removed, order kept')\n")

# Ignore the caller's git setup: use a fixed identity and no config or repo overrides.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(PYTHONPATH=str(REPO), PYTHONDONTWRITEBYTECODE="1",
           PYTHONUTF8="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
           GIT_AUTHOR_NAME="demo", GIT_AUTHOR_EMAIL="demo@example.invalid",
           GIT_COMMITTER_NAME="demo", GIT_COMMITTER_EMAIL="demo@example.invalid",
           # `python3` in the proof command is the interpreter running this demo
           PATH=os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")]))


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)

        def run(argv, expect=0) -> str:
            p = subprocess.run(argv, cwd=work, env=ENV, capture_output=True, text=True,
                               encoding="utf-8")
            if p.returncode != expect:
                raise SystemExit(f"demo failed: {shlex.join(argv)} exited {p.returncode}, "
                                 f"expected {expect}\n{p.stdout}{p.stderr}")
            return p.stdout.rstrip()

        def antilarp(args: str, expect=0) -> None:
            print(f"$ antilarp {args}")
            print(run([sys.executable, "-m", "antilarp", *shlex.split(args)], expect))

        (work / "dedupe.py").write_text(ORIGINAL)
        (work / "check.py").write_text(CHECK)
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "start"]):
            run(["git", *args])

        antilarp('add --limit "dedupe keeps duplicate rows" --domain capability --class tooling')

        print("\n# 1. Rejected: words are not evidence")
        antilarp('cross ll-0001 --crossing "fixed it" --proof "trust me"', expect=1)

        print("\n# 2. Rolled back: the fix loses row order, so its check fails")
        snap = run([sys.executable, "-m", "antilarp.loop", "snapshot"]).splitlines()[0]
        print("$ python3 -m antilarp.loop snapshot\n<snapshot>")
        (work / "dedupe.py").write_text(BAD_FIX)
        antilarp('cross ll-0001 --crossing "use a set" --proof-cmd "python3 check.py"', expect=1)
        run(["git", "restore", f"--source={snap}", "--", "dedupe.py"])
        print("$ git restore --source=<snapshot> -- dedupe.py")
        if (work / "dedupe.py").read_text() != ORIGINAL:
            raise SystemExit("demo failed: rollback did not restore dedupe.py")

        print("\n# 3. Accepted: the second fix passes the same check, and a high-stakes claim also names a reviewer")
        (work / "dedupe.py").write_text(GOOD_FIX)
        review = "--load-bearing --critic-by reviewer --critic-verdict confirm"
        antilarp(f'cross ll-0001 --crossing "use dict.fromkeys" --proof-cmd "python3 check.py" {review}')
    return 0


if __name__ == "__main__":
    sys.exit(main())
