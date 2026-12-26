#!/usr/bin/env python3
"""test_loop.py — the bounded-autonomous-loop safety harness, as a real test module.

Every HALT path (GO / DRY / CAP / STOP-flag), the dry-reset on a real cross, and the
dry>=max satiety clamp, exercised on a throwaway state dir with a no-op snapshot
(hermetic — no git, no real ledger). The git snapshot runs in a throwaway repository."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from antilarp.loop import Loop, git_snapshot, selftest  # noqa: E402


class LoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lp = Loop(Path(self.tmp.name), snapshot_fn=lambda root, label="": "deadbeef")

    def tearDown(self):
        self.tmp.cleanup()

    def test_go_at_start(self):
        self.lp.start(max_cycles=3, dry=2)
        go, msg = self.lp.preflight()
        self.assertTrue(go)
        self.assertIn("GO", msg)

    def test_dry_halts(self):
        self.lp.start(max_cycles=3, dry=2)
        self.lp.tick(crossed=0, candidates=1)
        self.lp.tick(crossed=0, candidates=0)
        go, msg = self.lp.preflight()
        self.assertFalse(go)
        self.assertIn("DRY", msg)

    def test_cap_halts(self):
        self.lp.start(max_cycles=3, dry=2)
        st = self.lp.load(); st["cycle"] = 3; self.lp.save(st)
        go, msg = self.lp.preflight()
        self.assertFalse(go)
        self.assertIn("MAX_CYCLES", msg)

    def test_stop_flag_halts(self):
        # the STOP flag halts the loop even when state still reads "running" — write the
        # file directly (raise_stop also flips status, which would short-circuit preflight
        # on the no-running-loop check before it reaches the STOP test).
        self.lp.start(max_cycles=3, dry=2)
        self.lp.stop.write_text("x")
        go, msg = self.lp.preflight()
        self.assertFalse(go)
        self.assertIn("STOP", msg)

    def test_raise_stop_sets_status_and_writes_flag(self):
        self.lp.start(max_cycles=3, dry=2)
        self.lp.raise_stop("manual")
        self.assertTrue(self.lp.stop.exists())
        self.assertEqual(self.lp.load()["status"], "halted-stop")
        go, _ = self.lp.preflight()
        self.assertFalse(go)

    def test_real_cross_resets_dry(self):
        self.lp.start(max_cycles=3, dry=2)
        self.lp.tick(crossed=0, candidates=1)
        self.assertEqual(self.lp.load()["consecutive_dry"], 1)
        self.lp.tick(crossed=1, candidates=2)
        self.assertEqual(self.lp.load()["consecutive_dry"], 0)

    def test_dry_ge_max_clamps_so_satiety_can_fire(self):
        self.lp.start(max_cycles=40, dry=99)
        self.assertLess(self.lp.load()["dry_threshold"], 40)

    def test_snapshot_is_recorded(self):
        self.lp.start(max_cycles=3, dry=2)
        snap = self.lp.snapshot("before-cross")
        self.assertEqual(snap, "deadbeef")
        self.assertEqual(self.lp.load()["snapshots"][-1]["sha"], "deadbeef")

    def test_selftest_passes(self):
        self.assertTrue(selftest())


class GitSnapshotTests(unittest.TestCase):
    """The user's real index is byte-identical after a snapshot, whether or not it worked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root, self.scratch = base / "repo", base / "scratch"
        self.root.mkdir()
        self.scratch.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        for p in (mock.patch.dict(os.environ, env, clear=True),
                  mock.patch.object(tempfile, "tempdir", str(self.scratch))):
            p.start()
            self.addCleanup(p.stop)
        self._git("init", "-q")

    def tearDown(self):
        self.tmp.cleanup()

    def _git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True,
                              capture_output=True, text=True).stdout

    def _stage_work(self):
        (self.root / "a.txt").write_text("one\n")
        self._git("add", "a.txt")
        self._git("commit", "-q", "-m", "first")
        (self.root / "a.txt").write_text("staged\n")
        self._git("add", "a.txt")
        (self.root / "a.txt").write_text("unstaged\n")
        (self.root / "new.txt").write_text("untracked\n")
        return self._index()

    def _index(self):
        return (self.root / ".git" / "index").read_bytes()

    def test_success_captures_everything_and_keeps_the_index(self):
        before = self._stage_work()
        snap = git_snapshot(self.root, "x")
        self.assertEqual(self._index(), before)
        self.assertEqual(self._git("show", ":a.txt"), "staged\n")
        self.assertEqual(self._git("show", f"{snap}:a.txt"), "unstaged\n")
        self.assertEqual(self._git("show", f"{snap}:new.txt"), "untracked\n")
        self.assertEqual(self._git("rev-parse", f"{snap}^"), self._git("rev-parse", "HEAD"))
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_failure_at_add_or_commit_keeps_the_index(self):
        before = self._stage_work()
        with mock.patch.dict(os.environ, GIT_AUTHOR_DATE="not a date"):
            with self.assertRaisesRegex(RuntimeError, "commit-tree"):
                git_snapshot(self.root)
        self.assertEqual(self._index(), before)
        (self.root / ".gitattributes").write_text("*.txt filter=broken\n")
        self._git("config", "filter.broken.clean", "false")
        self._git("config", "filter.broken.required", "true")
        with self.assertRaisesRegex(RuntimeError, "git add"):
            git_snapshot(self.root)
        self.assertEqual(self._index(), before)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_repository_without_commits(self):
        (self.root / "a.txt").write_text("one\n")
        snap = git_snapshot(self.root)
        self.assertEqual(self._git("show", f"{snap}:a.txt"), "one\n")
        self.assertFalse((self.root / ".git" / "index").exists())

    def test_tmpdir_inside_the_repository_is_not_captured(self):
        before = self._stage_work()
        inside = self.root / "tmp"
        inside.mkdir()
        (inside / "keep.txt").write_text("x\n")
        git_files = {p.name for p in (self.root / ".git").iterdir()}
        with mock.patch.dict(os.environ, TMPDIR=str(inside)), \
                mock.patch.object(tempfile, "tempdir", None):   # None: read TMPDIR again
            self.assertEqual(tempfile.gettempdir(), str(inside))
            snap = git_snapshot(self.root)
        self.assertEqual(self._git("ls-tree", "-r", "--name-only", snap).split(),
                         ["a.txt", "new.txt", "tmp/keep.txt"])
        self.assertEqual(self._index(), before)
        self.assertEqual({p.name for p in (self.root / ".git").iterdir()}, git_files)

    def test_snapshot_from_a_subdirectory_and_a_linked_worktree(self):
        self._stage_work()
        (self.root / "sub").mkdir()
        self.assertTrue(git_snapshot(self.root / "sub"))
        linked = self.root.parent / "linked"
        self._git("worktree", "add", "-q", str(linked))
        (linked / "b.txt").write_text("two\n")
        self.assertEqual(self._git("show", f"{git_snapshot(linked)}:b.txt"), "two\n")

    def test_outside_a_repository_raises(self):
        with self.assertRaisesRegex(RuntimeError, "rev-parse"):
            git_snapshot(self.scratch)


if __name__ == "__main__":
    _runner = unittest.TextTestRunner(verbosity=1)
    _suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    _result = _runner.run(_suite)
    print(f"test_loop: {'PASS' if _result.wasSuccessful() else 'FAIL'} — {_result.testsRun} invariants")
    sys.exit(0 if _result.wasSuccessful() else 1)
