#!/usr/bin/env python3
"""test_executable_proof.py: what counts as proof, and what the ledger does with it.

Text is a claim. A command the ledger ran is checked evidence. Every
crossing needs the second kind. These tests pin what is accepted, what is recorded, and
what replay refuses."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from antilarp import ledger as lg  # noqa: E402
from antilarp.cli import main as cli_main  # noqa: E402
from antilarp.policies.agent_self_improvement import POLICY  # noqa: E402
from antilarp.policy import DEFAULT_POLICY, LimitPolicy  # noqa: E402

CONFIRM = {"by": "reviewer", "verdict": "confirm"}


def py(code: str) -> str:
    return shlex.join([sys.executable, "-c", code])


class ExecutableProofTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.path = self.home / "ledger.jsonl"
        self.book = lg.Ledger(self.path, POLICY)

    def tearDown(self):
        self.tmp.cleanup()

    def _add(self, domain="capability", cls="tooling"):
        return self.book.add("a wall", domain, cls)["id"]

    def _status(self, lid="ll-0001"):
        return self.book.state()[lid]["status"]

    def _cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--ledger", str(self.path), *args])
        return code, out.getvalue()

    # --- text-only proof -------------------------------------------------------

    def test_trust_me_refused_when_load_bearing(self):
        self._add()
        ok, _, msg = self.book.cross("ll-0001", "did it", "trust me", load_bearing=True, critic=CONFIRM)
        self.assertFalse(ok)
        self.assertIn("needs executable proof", msg)
        self.assertEqual(self._status(), "found")

    def test_trust_me_refused_at_the_direct_writer(self):
        self._add()
        ev = lg._event("ll-0001", "crossed", crossing="x", proof="trust me",
                       load_bearing=True, critic=CONFIRM)
        with self.assertRaisesRegex(ValueError, "needs executable proof"):
            lg.append_event(ev, self.path, self.home, POLICY)

    def test_trust_me_refused_when_not_load_bearing(self):
        self._add()
        before = self.path.read_bytes()
        code, out = self._cli("cross", "ll-0001", "--crossing", "did it", "--proof", "trust me")
        self.assertEqual(code, 1)
        self.assertIn("needs executable proof", out)
        self.assertEqual(self.path.read_bytes(), before)

    def test_ordinary_trust_me_refused_at_the_direct_writer(self):
        self._add()
        ev = lg._event("ll-0001", "crossed", crossing="x", proof="trust me")
        for policy in (POLICY, DEFAULT_POLICY, LimitPolicy()):
            with self.assertRaisesRegex(ValueError, "needs executable proof"):
                lg.append_event(ev, self.path, self.home, policy)
        self.assertEqual(self._status(), "found")

    def test_identity_text_can_be_surfaced_but_not_crossed(self):
        self._add("identity", "flinch")
        self.assertTrue(self.book.cross("ll-0001", "x", "trust me")[0])
        self.assertEqual(self._status(), "surfaced")
        ok, _, msg = self.book.cross("ll-0001", "x", "trust me", joint=True)
        self.assertFalse(ok)
        self.assertIn("needs executable proof", msg)
        self.assertTrue(self.book.cross("ll-0001", "x", joint=True, proof_cmd=py("pass"))[0])

    def test_relaxed_policy_labels_text_unverified_and_still_guards_load_bearing(self):
        self.book.policy = replace(POLICY, require_executable_proof=False)
        self._add()
        ok, _, msg = self.book.cross("ll-0001", "did it", "trust me", load_bearing=True, critic=CONFIRM)
        self.assertFalse(ok)
        self.assertIn("needs executable proof", msg)
        self.assertTrue(self.book.cross("ll-0001", "did it", "trust me")[0])
        self.assertNotIn("proof_run", self.book.state()["ll-0001"])
        self.assertIn("unverified: text-only proof", self.book.render())
        self.assertIn("1 crossed (0 command-checked)", self.book.render())

    def test_non_text_proof_is_not_proof(self):
        self._add()
        for value in (None, [], 1, True):
            ev = {"id": "ll-0001", "status": "crossed", "crossing": "x", "proof": value}
            with self.assertRaisesRegex(ValueError, "no fake green"):
                lg.append_event(ev, self.path, self.home, POLICY)

    # --- running the command ---------------------------------------------------

    def test_passing_command_records_exit_code_hash_and_time(self):
        self._add()
        cmd = py("import sys; sys.stdout.write('out'); sys.stderr.write('err')")
        code, out = self._cli("cross", "ll-0001", "--crossing", "built it", "--proof-cmd", cmd,
                              "--load-bearing", "--critic-by", "reviewer", "--critic-verdict", "confirm")
        self.assertEqual(code, 0, out)
        run = self.book.state()["ll-0001"]["proof_run"]
        self.assertEqual(run["command"], cmd)
        self.assertEqual(run["exit_code"], 0)
        self.assertEqual(run["output_sha256"], hashlib.sha256(b"outerr").hexdigest())
        self.assertRegex(run["ran_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
        self.assertIn("1 crossed (1 command-checked)", self.book.render())

    def test_failing_command_refused_even_when_not_load_bearing(self):
        self._add()
        before = self.path.read_bytes()
        code, out = self._cli("cross", "ll-0001", "--crossing", "x", "--proof", "all green",
                              "--proof-cmd", py("raise SystemExit(3)"))
        self.assertEqual(code, 1)
        self.assertIn("exited 3", out)
        self.assertEqual(self.path.read_bytes(), before)

    def test_command_that_cannot_run_is_refused(self):
        self._add()
        for cmd in ("no-such-program-antilarp", "", "   ", "unbalanced 'quote", "nul\0byte"):
            ok, _, msg = self.book.cross("ll-0001", "x", "y", proof_cmd=cmd)
            self.assertFalse(ok, repr(cmd))
            self.assertIn("proof command", msg)
        self.assertEqual(self._status(), "found")

    def test_timeout_refused_and_kills_descendants(self):
        self._add()
        marker = self.home / "survived"
        child = f"import time, pathlib; time.sleep(2); pathlib.Path({str(marker)!r}).touch()"
        parent = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
        ok, _, msg = self.book.cross("ll-0001", "x", proof_cmd=py(parent), proof_timeout=0.7)
        self.assertFalse(ok)
        self.assertIn("timed out", msg)
        time.sleep(2)
        self.assertFalse(marker.exists())

    def test_bad_timeouts_refused(self):
        for t in (0, -1, float("nan"), float("inf")):
            run, problem = lg.run_proof(py("pass"), timeout=t)
            self.assertIsNone(run)
            self.assertIn("timeout", problem)

    def test_no_shell_interpretation(self):
        marker = self.home / "injected"
        run, problem = lg.run_proof(py("pass") + f" ; touch {shlex.quote(str(marker))}")
        self.assertIsNone(problem)
        self.assertEqual(run["exit_code"], 0)
        self.assertFalse(marker.exists())

    def test_illegal_crossing_never_runs_the_command(self):
        marker = self.home / "ran"
        cmd = py(f"import pathlib; pathlib.Path({str(marker)!r}).touch()")
        self._add(cls="substrate")
        self._add()
        self.assertFalse(self.book.cross("ll-0001", "x", proof_cmd=cmd)[0])
        self.assertFalse(self.book.cross("ll-0002", "x", proof_cmd=cmd, load_bearing=True)[0])
        self.assertFalse(marker.exists())
        self.assertTrue(self.book.cross("ll-0002", "x", proof_cmd=cmd)[0])
        self.assertTrue(marker.exists())

    def test_surfaced_claim_keeps_its_record_through_a_note(self):
        self._add("identity", "flinch")
        ok, ev, _ = self.book.cross("ll-0001", "x", proof_cmd=py("pass"))
        self.assertTrue(ok)
        self.assertEqual(ev["status"], "surfaced")
        self.book.note("ll-0001", "discuss")
        self.assertEqual(self.book.state()["ll-0001"]["proof_run"], ev["proof_run"])

    # --- replay ----------------------------------------------------------------

    def _tamper(self, **changes):
        """Bank a good crossing, then hand-edit its recorded run on disk."""
        self._add()
        self.assertTrue(self.book.cross("ll-0001", "x", proof_cmd=py("pass"))[0])
        found, crossed = [json.loads(s) for s in self.path.read_text().splitlines()]
        crossed["proof_run"].update(changes)
        self.path.write_text(json.dumps(found) + "\n" + json.dumps(crossed) + "\n")

    def test_replay_accepts_an_untouched_ledger(self):
        self._tamper()
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)

    def test_replay_refuses_a_text_only_crossing(self):
        self._add()
        with self.path.open("a") as f:   # as an older version, or a hand edit, would store it
            f.write(json.dumps({"id": "ll-0001", "status": "crossed", "crossing": "did it",
                                "proof": "trust me"}) + "\n")
        code, out = self._cli("replay", str(self.path))
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", out)
        self.assertIn("needs executable proof", out)
        self.assertIn("0 crossed", out)
        self.assertIn("unverified: text-only proof", self._cli("list")[1])

    def test_replay_rejects_nonzero_exit(self):
        self._tamper(exit_code=1)
        code, out = self._cli("replay", str(self.path))
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", out)
        self.assertIn("exited 1", out)
        self.assertIn("0 crossed", out)
        self.assertIn("INVALID proof record", self._cli("list")[1])

    def test_malformed_records_refused(self):
        good = lg.run_proof(py("pass"))[0]
        self.assertIsNone(lg._proof_run_problem(good))
        bad = [None, [], "ok", {}] + [{**good, **c} for c in (
            {"exit_code": False}, {"exit_code": 0.0}, {"exit_code": "0"}, {"exit_code": None},
            {"command": " "}, {"command": None}, {"output_sha256": "abc"},
            {"output_sha256": "0" * 64 + "\n"}, {"ran_at": "yesterday"}, {"ran_at": None})]
        self._add()
        for run in bad:
            ev = {"id": "ll-0001", "status": "crossed", "crossing": "x", "proof": "y", "proof_run": run}
            with self.assertRaises(ValueError, msg=repr(run)):
                lg.append_event(ev, self.path, self.home, POLICY)

    def test_replay_never_runs_recorded_commands(self):
        marker = self.home / "ran"
        self._tamper(command=py(f"import pathlib; pathlib.Path({str(marker)!r}).touch()"))
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)
        self.assertFalse(marker.exists())

    # --- shipped examples ------------------------------------------------------

    def test_sample_ledger_replays_and_its_proofs_reproduce(self):
        sample = REPO / "examples" / "sample-ledger.jsonl"
        self.assertEqual(self._cli("replay", str(sample))[0], 0)
        state = lg.fold_events(lg.load_events(sample, sample.parent))
        crossed = [e for e in state.values() if e["status"] == "crossed"]
        self.assertEqual([e["id"] for e in crossed], ["ll-0001", "ll-0005"])
        for recorded in (e["proof_run"] for e in crossed):
            argv = [sys.executable, *shlex.split(recorded["command"])[1:]]
            again, problem = lg.run_proof(shlex.join(argv), cwd=REPO)
            self.assertIsNone(problem)
            self.assertEqual((again["exit_code"], again["output_sha256"]), (0, recorded["output_sha256"]))

    def test_readme_shows_the_real_quickstart_output(self):
        p = subprocess.run([sys.executable, str(REPO / "examples" / "quickstart.py")],
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(p.stdout.strip(), (REPO / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    _suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    _result = unittest.TextTestRunner(verbosity=1).run(_suite)
    _ok = _result.wasSuccessful()
    print(f"test_executable_proof: {'PASS' if _ok else 'FAIL'}: {_result.testsRun} tests "
          f"({len(_result.failures)} fail, {len(_result.errors)} error)")
    sys.exit(0 if _ok else 1)
