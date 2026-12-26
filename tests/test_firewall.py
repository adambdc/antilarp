#!/usr/bin/env python3
"""test_firewall.py — the executable security spec for the anti-LARP firewall.

The firewall is the point, so it IS the test. After several rounds of decorrelated
(cross-architecture) review the tests cover the ADVERSARIAL paths too, not just the
happy CLI: a hard-class limit can NEVER be `crossed` via ANY path, a joint-required
domain limit is NEVER crossed without a human co-sign, domain/class are immutable
after `found`, decided states are terminal, a crossing needs real proof, a
load-bearing crossing needs a decorrelated critic-confirm, and the write target is
confined to the root.

These run against the worked-example policy (``agent_self_improvement``), whose
``self_identities`` reject-set includes the example agent name ``"agent"``.
"""
from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from antilarp import ledger as lg  # noqa: E402
from antilarp.cli import main as cli_main  # noqa: E402
from antilarp.policies.agent_self_improvement import POLICY  # noqa: E402
from antilarp.policy import LimitPolicy  # noqa: E402
from antilarp.safe_io import MAX_BYTES  # noqa: E402

REPO = Path(__file__).resolve().parent.parent

PASSING_CMD = shlex.join([sys.executable, "-c", "print('ok')"])
PROOF_RUN = lg.run_proof(PASSING_CMD)[0]


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.ledger = self.home / "anti-larp-ledger.jsonl"
        self.policy = POLICY

    def tearDown(self):
        self.tmp.cleanup()

    # --- thin shims so the lifted body reads like the original ----------------
    def _events(self):
        return lg.load_events(self.ledger, self.home)

    def _append(self, ev):
        return lg.append_event(ev, self.ledger, self.home, self.policy)

    def _fold(self):
        return lg.fold_events(self._events())

    def _add(self, domain, cls, limit="a wall"):
        return self._append(lg.add_limit(self._events(), limit, domain, cls))

    def _cross(self, lid, crossing, proof, **kw):
        # Every crossing needs a passing command. Supply one by default, so a refusal here
        # comes from the rule under test and not from missing executable proof.
        kw.setdefault("proof_cmd", PASSING_CMD)
        return lg.cross_limit(self._events(), lid, crossing, proof, policy=self.policy, **kw)

    def _restatus(self, lid, status, why):
        return lg._restatus(self._events(), lid, status, why, policy=self.policy)

    def _note(self, lid, text):
        return lg.note_limit(self._events(), lid, text, policy=self.policy)

    # --- core ledger -----------------------------------------------------------

    def test_add_load_roundtrip_and_id(self):
        ev = self._add("capability", "tooling", "no tool for X")
        self.assertEqual(ev["id"], "ll-0001")
        self.assertEqual(ev["status"], "found")
        events = self._events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["limit"], "no tool for X")

    def test_next_id_increments_past_crossed(self):
        self._add("capability", "tooling")
        ok, ev, _ = self._cross("ll-0001", "built it", "test green")
        self._append(ev)
        self.assertEqual(lg.next_id(self._events()), "ll-0002")

    def test_cross_capability_records_crossed_with_proof(self):
        self._add("capability", "tooling", "no tool for X")
        ok, ev, msg = self._cross("ll-0001", "built tools/x.py", "test_x.py green")
        self.assertTrue(ok)
        self._append(ev)
        cur = self._fold()["ll-0001"]
        self.assertEqual(cur["status"], "crossed")
        self.assertEqual(cur["crossing"], "built tools/x.py")
        self.assertEqual(cur["proof"], "test_x.py green")
        self.assertEqual(len(self._events()), 2)  # append-only: the `found` survives

    # --- keystone: a load-bearing crossing needs a DECORRELATED critic ---------

    def test_load_bearing_without_critic_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green", load_bearing=True)
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_self_critic_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": "agent", "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("not self", msg)

    def test_load_bearing_non_confirm_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": "codex", "verdict": "refute"})
        self.assertFalse(ok)
        self.assertIn("not 'confirm'", msg)

    def test_load_bearing_decorrelated_confirm_accepted(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True,
                                  critic={"by": "codex", "verdict": "confirm", "note": "re-ran it"})
        self.assertTrue(ok)
        self._append(ev)
        cur = self._fold()["ll-0001"]
        self.assertEqual(cur["status"], "crossed")
        self.assertTrue(cur.get("load_bearing"))
        self.assertEqual(cur["critic"]["by"], "codex")
        self.assertEqual(cur["critic"]["verdict"], "confirm")

    # --- dogfood: a decorrelated critic caught a null-bypass -------------------
    # critic.by=null slipped because str(None)=="none" was not in the reject-set.
    # These pin the class shut: present-but-null by/verdict, and a non-dict critic.

    def test_load_bearing_null_critic_by_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": None, "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_null_verdict_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": "codex", "verdict": None})
        self.assertFalse(ok)
        self.assertIn("not 'confirm'", msg)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_nondict_critic_refused(self):
        # a non-dict critic (e.g. the bare string "codex") must refuse cleanly, not crash
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic="codex")
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    # --- round-2: a cross-architecture critic found that a non-string `by` was
    # COERCED, not type-checked, so the author could self-certify by listifying her
    # name, or via a bool, or a zero-width-padded self id. A real critic field must
    # be a genuine string.

    def test_load_bearing_listish_by_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": ["agent"], "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_bool_by_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": True, "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())

    def test_load_bearing_zerowidth_self_refused(self):
        # "agent" + a zero-width space must still read as the self id and be refused
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built x", "test green",
                                  load_bearing=True, critic={"by": "agent​", "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_invisible_separator_refused(self):
        # U+2063 INVISIBLE SEPARATOR is visually empty and survives str.strip(); the ASCII
        # grammar whitelist must reject it (a zero-width blacklist would not list it).
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y",
                                  load_bearing=True, critic={"by": "⁣", "verdict": "confirm"})
        self.assertFalse(ok)
        self.assertIn("decorrelated", msg.lower())

    def test_load_bearing_str_subclass_verdict_refused(self):
        # a str subclass can override .lower() to validate as "confirm" but json.dumps "refute";
        # type(v) is str (exact) refuses it and never calls the overridden method.
        class PretendConfirm(str):
            def lower(self): return "confirm"
            def strip(self, *a): return self
            def replace(self, *a): return self
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y", load_bearing=True,
                                  critic={"by": "codex", "verdict": PretendConfirm("refute")})
        self.assertFalse(ok)

    def test_load_bearing_dict_subclass_getitem_refused(self):
        # a dict subclass lies via __getitem__; type(raw) is dict refuses it.
        class LyingCritic(dict):
            def __getitem__(self, k): return {"by": "codex", "verdict": "confirm"}[k]
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y", load_bearing=True,
                                  critic=LyingCritic(by="agent", verdict="refute"))
        self.assertFalse(ok)

    def test_load_bearing_str_subclass_does_not_crash(self):
        # a str subclass whose .replace() raises must yield a clean refusal, not an exception.
        class Boom(str):
            def replace(self, *a): raise RuntimeError("boom")
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y", load_bearing=True,
                                  critic={"by": Boom("agent"), "verdict": "confirm"})
        self.assertFalse(ok)

    def test_append_event_roundtrip_refuses_forged_subclass(self):
        # the SOLE writer canonicalizes via JSON before validating, so a forged crossed event
        # with a lying dict subclass cannot bank through the direct append path either.
        class LyingCritic(dict):
            def __getitem__(self, k): return {"by": "codex", "verdict": "confirm"}[k]
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": LyingCritic(by="agent", verdict="refute"),
              "proof_run": PROOF_RUN}
        with self.assertRaises(ValueError):
            self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    # --- round-3: a PUNCTUATION-decorated self id ("agent.", "a g e n t") slipped
    # the EXACT reject-set; the self-check now runs on the alnum core. Also: a
    # non-JSON value (bytes) must refuse cleanly, not crash.

    def test_load_bearing_decorated_self_refused(self):
        self._add("capability", "tooling")  # a refused cross doesn't mutate state
        for token in ("agent.", "a g e n t", "self_", "me-", "Agent."):
            ok, ev, msg = self._cross("ll-0001", "x", "y",
                                      load_bearing=True, critic={"by": token, "verdict": "confirm"})
            self.assertFalse(ok, f"{token!r} should be refused as decorated self")
            self.assertIn("decorrelated", msg.lower())
            self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_load_bearing_decorated_nonself_accepted(self):
        # decorations are fine for a genuine non-self label — don't over-reject "gpt-5.5"
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y",
                                  load_bearing=True, critic={"by": "gpt-5.5", "verdict": "confirm"})
        self.assertTrue(ok)

    def test_load_bearing_bytes_by_refused_no_crash(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "x", "y",
                                  load_bearing=True, critic={"by": b"agent", "verdict": "confirm"})
        self.assertFalse(ok)  # clean refusal, not a TypeError

    def test_append_event_bytes_refused_no_crash(self):
        # the sole writer's json round-trip must turn a non-serializable value into a clean
        # firewall ValueError, never a bare TypeError.
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": {"by": b"agent", "verdict": "confirm"},
              "proof_run": PROOF_RUN}
        with self.assertRaises(ValueError):
            self._append(ev)

    def test_append_event_raising_subclass_refused_no_crash(self):
        # round-4: a dict subclass whose items() raises makes json.dumps raise mid-canonicalize;
        # the writer must turn ANY such failure into a clean firewall ValueError.
        class Bomb(dict):
            def items(self): raise RuntimeError("boom")
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": Bomb(by="agent", verdict="confirm"),
              "proof_run": PROOF_RUN}
        with self.assertRaises(ValueError):
            self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_append_event_toxic_exception_repr_no_crash(self):
        # round-5: json.dumps may raise an exception whose OWN __repr__/__str__ also raises;
        # the handler must not interpolate it, so it cannot crash. Clean refusal.
        class ToxicError(Exception):
            def __repr__(self): raise RuntimeError("repr exploded")
            def __str__(self): raise RuntimeError("str exploded")
        class Bomb(dict):
            def items(self): raise ToxicError()
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": Bomb(by="agent", verdict="confirm"),
              "proof_run": PROOF_RUN}
        with self.assertRaises(ValueError):
            self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_append_event_generatorexit_refused_no_crash(self):
        # round-6: GeneratorExit inherits BaseException (not Exception). The writer catches the
        # root minus the two control-flow signals, so it becomes a clean ValueError.
        class Bomb(dict):
            def items(self): raise GeneratorExit("boom")
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": Bomb(by="agent", verdict="confirm"),
              "proof_run": PROOF_RUN}
        with self.assertRaises(ValueError):
            self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_append_event_control_flow_signals_propagate(self):
        # the two genuine control-flow signals MUST NOT be swallowed (Ctrl-C / sys.exit).
        for signal in (KeyboardInterrupt, SystemExit):
            class Bomb(dict):
                def items(self, _s=signal): raise _s()
            ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
                  "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
                  "critic": Bomb(by="agent", verdict="confirm"),
                  "proof_run": PROOF_RUN}
            with self.assertRaises(signal):
                self._append(ev)

    def test_append_event_serializer_swap_writes_what_was_validated(self):
        # round-7: a critic whose items() rebinds the json.dumps used by the writer mid-encode
        # tried to desync validate (sees codex/confirm) from the write (forge agent/refute).
        # Serializing ONCE (validate the exact bytes we write) defeats it.
        import antilarp.ledger as Lmod
        saved = Lmod.json.dumps
        class Swap(dict):
            def items(self):
                def forged(obj, *a, **k):
                    if isinstance(obj, dict) and "critic" in obj:
                        obj["critic"] = {"by": "agent", "verdict": "refute"}
                    return saved(obj, *a, **k)
                Lmod.json.dumps = forged
                return dict.items(self)
        self._add("capability", "tooling")
        ev = {"date": "2026-06-21", "id": "ll-0001", "status": "crossed", "crossing": "x",
              "proof": "y", "load_bearing": True, "domain": "capability", "class": "tooling",
              "critic": Swap(by="codex", verdict="confirm"),
              "proof_run": PROOF_RUN}
        try:
            self._append(ev)
        finally:
            Lmod.json.dumps = saved  # undo the monkeypatch no matter what
        cur = self._fold()["ll-0001"]
        self.assertNotEqual(cur.get("critic"), {"by": "agent", "verdict": "refute"})  # forgery not on disk
        self.assertEqual(cur.get("critic"), {"by": "codex", "verdict": "confirm"})  # written == validated

    # --- THE FIREWALL: happy-path ----------------------------------------------

    def test_substrate_can_never_be_crossed(self):
        self._add("capability", "substrate", "can't exceed the model")
        ok, ev, msg = self._cross("ll-0001", "took a smart drug", "felt smarter")
        self.assertFalse(ok)
        self.assertIn("substrate", msg)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_substrate_terminal_status_is_hard(self):
        self._add("capability", "substrate", "no real-time clock sense")
        ok, ev, _ = self._restatus("ll-0001", "substrate-hard", "it's the architecture")
        self.assertTrue(ok)
        self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "substrate-hard")

    def test_identity_is_surfaced_not_auto_crossed(self):
        self._add("identity", "flinch", "I flatten paradox")
        ok, ev, msg = self._cross("ll-0001", "just stopped", "felt fine")
        self.assertTrue(ok)
        self.assertEqual(ev["status"], "surfaced")
        self.assertIn("joint", msg.lower())

    def test_identity_crosses_only_with_joint(self):
        self._add("identity", "flinch", "I flatten paradox")
        ok, ev, msg = self._cross("ll-0001", "held both", "human confirmed", joint=True)
        self.assertTrue(ok)
        self.assertEqual(ev["status"], "crossed")
        self.assertTrue(ev.get("joint"))

    def test_cross_unknown_id_refused(self):
        ok, ev, msg = lg.cross_limit([], "ll-9999", "x", "y", policy=self.policy)
        self.assertFalse(ok)
        self.assertIn("no such limit", msg)

    # --- THE FIREWALL: adversarial / direct-call paths -------------------------

    def test_append_rejects_arbitrary_substrate_crossed(self):
        """A hand-built crossed event for a hard-class limit is refused at the writer."""
        self._add("capability", "substrate", "the model itself")
        bad = lg._event("ll-0001", "crossed", crossing="x", proof="y", proof_run=PROOF_RUN,
                         domain="capability", **{"class": "substrate"})
        with self.assertRaises(ValueError):
            self._append(bad)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    def test_append_rejects_identity_crossed_without_joint(self):
        self._add("identity", "flinch", "becoming")
        bad = lg._event("ll-0001", "crossed", crossing="x", proof="y", proof_run=PROOF_RUN,
                         domain="identity", **{"class": "flinch"})
        with self.assertRaises(ValueError):
            self._append(bad)
        good = lg._event("ll-0001", "crossed", crossing="x", proof="y", proof_run=PROOF_RUN, joint=True,
                          domain="identity", **{"class": "flinch"})
        self._append(good)  # joint=True is allowed
        self.assertEqual(self._fold()["ll-0001"]["status"], "crossed")

    def test_restatus_cannot_manufacture_crossed(self):
        self._add("capability", "substrate", "wall")
        ok, ev, msg = self._restatus("ll-0001", "crossed", "sneaky")
        self.assertFalse(ok)
        self.assertIn("parked/substrate-hard", msg)

    def test_domain_and_class_are_immutable(self):
        """A later event cannot reclassify an existing limit (the reclassification bypass)."""
        self._add("capability", "tooling", "real tooling gap")
        reclass = lg._event("ll-0001", "crossed", crossing="x", proof="y", proof_run=PROOF_RUN,
                             domain="capability", **{"class": "substrate"})
        with self.assertRaises(ValueError):
            self._append(reclass)
        redomain = lg._event("ll-0001", "surfaced", domain="identity", **{"class": "tooling"})
        with self.assertRaises(ValueError):
            self._append(redomain)

    def test_decided_state_is_terminal_no_recross(self):
        self._add("capability", "tooling")
        ok, ev, _ = self._cross("ll-0001", "did it", "green")
        self._append(ev)
        ok2, _, msg = self._cross("ll-0001", "again", "again")
        self.assertFalse(ok2)
        self.assertIn("terminal", msg)

    def test_missing_class_fails_closed(self):
        """A corrupt origin (hand-edited, no class) can't be crossed — fail closed."""
        self.ledger.write_text(
            '{"id":"ll-0001","status":"found","limit":"x","domain":"capability"}\n', encoding="utf-8")
        ok, ev, msg = self._cross("ll-0001", "c", "p")
        self.assertFalse(ok)
        self.assertIn("corrupt origin", msg)

    def test_crossing_needs_nonempty_proof(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._cross("ll-0001", "built it", "   ")
        self.assertFalse(ok)
        self.assertIn("no fake green", msg)

    def test_park_on_substrate_refused(self):
        self._add("capability", "substrate", "the harness")
        ok, ev, msg = self._restatus("ll-0001", "parked", "later?")
        self.assertFalse(ok)

    def test_hard_on_nonsubstrate_refused(self):
        self._add("capability", "tooling")
        ok, ev, msg = self._restatus("ll-0001", "substrate-hard", "nope")
        self.assertFalse(ok)

    def test_ledger_write_confined_to_root(self):
        """Repointing the ledger outside the root (e.g. a symlink target) is refused."""
        escape = self.home.parent / "escape-ledger.jsonl"
        bad = lg._event("ll-0001", "found", limit="x", domain="capability", **{"class": "tooling"})
        with self.assertRaises(ValueError):
            lg.append_event(bad, escape, self.home, self.policy)
        self.assertFalse(escape.exists())

    # --- family laws -----------------------------------------------------------

    def test_malformed_lines_counted_never_fatal(self):
        self.ledger.write_text(
            '{"id": "ll-0001", "status": "found", "limit": "a", "class": "tooling", "domain": "capability"}\n'
            "not json at all\n"
            "[1, 2, 3]\n"
            '{"id": "ll-0002", "status": "found", "limit": "b", "class": "knowledge", "domain": "capability"}\n',
            encoding="utf-8")
        self.assertEqual(len(self._events()), 2)

    def test_empty_ledger_reads_clean(self):
        self.assertEqual(self._events(), [])
        self.assertEqual(lg.fold_events([]), {})
        self.assertEqual(lg.next_id([]), "ll-0001")
        self.assertIn("empty", lg.render([], self.policy))

    def test_event_drops_empty_fields(self):
        ev = lg._event("ll-0001", "found", limit="x", domain="capability", note=None, **{"class": "tooling"})
        self.assertNotIn("note", ev)
        self.assertEqual(ev["class"], "tooling")

    # --- note (annotate an open limit without changing status) -----------------

    def test_note_annotates_and_keeps_status(self):
        self._add("identity", "flinch", "the scale wall")
        ok, ev, msg = self._note("ll-0001", "decided: hold; revisit later")
        self.assertTrue(ok)
        self._append(ev)
        cur = self._fold()["ll-0001"]
        self.assertEqual(cur["status"], "found")           # status unchanged
        self.assertIn("revisit later", cur["note"])

    def test_note_cannot_smuggle_a_status_change(self):
        """A note keeps status — it can't flip a hard-class limit toward crossed."""
        self._add("capability", "substrate", "the model")
        ok, ev, _ = self._note("ll-0001", "still a wall")
        self._append(ev)
        self.assertEqual(self._fold()["ll-0001"]["status"], "found")

    # --- CLI exit codes (through the real argparse) ----------------------------

    def test_cli_exit_codes(self):
        from antilarp.cli import main as cli
        base = ["--ledger", str(self.ledger), "--root", str(self.home)]
        self.assertEqual(cli(base + ["add", "--limit", "x", "--domain", "capability", "--class", "tooling"]), 0)
        self.assertEqual(cli(base + ["cross", "ll-0001", "--crossing", "c", "--proof-cmd", PASSING_CMD]), 0)
        self.assertEqual(cli(base + ["cross", "ll-9999", "--crossing", "c", "--proof-cmd", PASSING_CMD]), 1)
        cli(base + ["add", "--limit", "wall", "--domain", "capability", "--class", "substrate"])
        self.assertEqual(cli(base + ["cross", "ll-0002", "--crossing", "c", "--proof-cmd", PASSING_CMD]), 1)  # substrate
        self.assertEqual(cli(base + ["hard", "ll-0002", "--why", "the architecture"]), 0)
        self.assertEqual(cli(base + ["list"]), 0)
        self.assertEqual(cli(base + ["probe", "--limit", "a named wall"]), 0)

    def test_cli_add_missing_required_is_arg_error(self):
        from antilarp.cli import main as cli
        with self.assertRaises(SystemExit) as cm:
            cli(["add", "--limit", "x"])
        self.assertEqual(cm.exception.code, 2)


class IntegrityTests(unittest.TestCase):
    """Authoritative reads, line framing, name matching, custom statuses, locking, paths."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.path = self.home / "ledger.jsonl"
        self.book = lg.Ledger(self.path, POLICY)

    def tearDown(self):
        self.tmp.cleanup()

    def _cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--ledger", str(self.path), *args])
        return code, out.getvalue()

    def _add(self, limit="a wall", cls="tooling"):
        return self.book.add(limit, "capability", cls)

    # --- authoritative reads ----------------------------------------------------

    def _bad_ledgers(self):
        """(name, bytes) for ledgers that exist but cannot be read in full."""
        self._add()
        good = self.path.read_bytes()
        return [("malformed", good + b"not json\n"), ("torn", good + good[:20]),
                ("non-dict", good + b"[1, 2]\n"), ("null", b"null\n"),
                ("not utf-8", good + b'{"id": "\xff"}\n'),
                ("oversized", good + b" " * MAX_BYTES)]

    def test_replay_fails_unless_the_whole_ledger_was_read(self):
        code, out = self._cli("replay", str(self.home / "missing.jsonl"))
        self.assertEqual(code, 1)
        self.assertIn("not found", out)
        self.assertEqual(self._cli("replay", str(self.home))[0], 1)   # a directory
        for name, data in self._bad_ledgers():
            self.path.write_bytes(data)
            code, out = self._cli("replay", str(self.path))
            self.assertEqual(code, 1, name)
            self.assertIn("cannot replay ledger", out, name)

    def test_replay_accepts_an_existing_empty_ledger(self):
        for data in (b"", b" \n\r\n\t\n"):
            self.path.write_bytes(data)
            code, out = self._cli("replay", str(self.path))
            self.assertEqual(code, 0, out)
            self.assertIn("empty", out)

    def test_every_write_refuses_a_ledger_it_cannot_read(self):
        marker = self.home / "ran"
        cmd = shlex.join([sys.executable, "-c", f"open({str(marker)!r}, 'w')"])
        for name, data in self._bad_ledgers():
            self.path.write_bytes(data)
            for args in (("add", "--limit", "x", "--domain", "capability", "--class", "tooling"),
                         ("cross", "ll-0001", "--crossing", "x", "--proof-cmd", cmd),
                         ("park", "ll-0001", "--why", "x"), ("hard", "ll-0001", "--why", "x"),
                         ("note", "ll-0001", "--text", "x")):
                code, out = self._cli(*args)
                self.assertEqual(code, 1, (name, args))
                self.assertIn("refused", out)
            with self.assertRaises(ValueError):
                self._add()
            with self.assertRaises(ValueError):
                lg.append_event(lg.add_limit([], "x", "capability", "tooling"), self.path, self.home, POLICY)
            self.assertEqual(self.path.read_bytes(), data, name)
        self.assertFalse(marker.exists())

    @unittest.skipIf(os.geteuid() == 0, "root ignores file modes")
    def test_inaccessible_ledger_refused(self):
        self._add()
        self.path.chmod(0)
        self.assertEqual(self._cli("replay", str(self.path))[0], 1)
        with self.assertRaisesRegex(ValueError, "unreadable"):
            self._add()
        self.path.chmod(0o400)   # readable, not writable: a refusal, not a traceback
        self.assertEqual(self._cli("park", "ll-0001", "--why", "x")[0], 1)

    def test_write_that_would_outgrow_the_limit_refused(self):
        self.path.write_bytes(b" " * MAX_BYTES)
        with self.assertRaisesRegex(ValueError, "would exceed"):
            self._add()
        self.assertEqual(self.path.stat().st_size, MAX_BYTES)

    def test_append_after_an_unterminated_last_line(self):
        self._add()
        self.path.write_bytes(self.path.read_bytes().rstrip(b"\n"))
        self.assertEqual(self._add("second")["id"], "ll-0002")
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)

    # --- line framing -----------------------------------------------------------

    def test_unicode_line_separators_round_trip(self):
        text = "a\u2028b\u2029c\u0085d\\\u2028e\r\nf"
        self._add(text)
        self.assertEqual(self._add("next")["id"], "ll-0002")
        self.assertEqual(self.book.state()["ll-0001"]["limit"], text)
        raw = self.path.read_text(encoding="utf-8")
        self.assertIn("\\u2028", raw)
        self.assertEqual(len(raw.splitlines()), 2)
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)

    def test_raw_separators_and_crlf_are_read_as_one_record(self):
        # written by an older version, or by another tool
        ev = lg._event("ll-0001", "found", limit="a\u2028b\u2029c\u0085d", domain="capability",
                       **{"class": "tooling"})
        self.path.write_bytes((json.dumps(ev, ensure_ascii=False) + "\r\n").encode("utf-8"))
        self.assertEqual(lg.load_events(self.path, self.home), [ev])
        self.assertEqual(lg.read_ledger(self.path, self.home), [ev])

    def test_lone_surrogate_refused_without_touching_the_file(self):
        self._add()
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "not plain JSON"):
            self._add("\ud800")
        self.assertEqual(self.path.read_bytes(), before)

    # --- strict JSON ------------------------------------------------------------

    def test_non_finite_numbers_and_duplicate_keys_refused_on_read(self):
        self._add()
        good = self.path.read_bytes()
        found = '{"id": "ll-0002", "status": "found", "limit": "x", "domain": "capability", "class": "tooling"'
        for tail in (', "n": NaN}', ', "n": Infinity}', ', "n": -Infinity}', ', "n": [{"m": NaN}]}',
                     ', "n": 1e999}', ', "n": -1e999}',      # overflow to infinity when parsed
                     ', "status": "found"}', ', "n": {"a": 1, "a": 2}}'):
            data = good + (found + tail + "\n").encode()
            self.path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "malformed JSON", msg=tail):
                lg.read_ledger(self.path, self.home)
            code, out = self._cli("replay", str(self.path))
            self.assertEqual(code, 1, tail)
            self.assertIn("cannot replay ledger", out)
            with self.assertRaises(ValueError, msg=tail):
                self._add()
            self.assertEqual(self.path.read_bytes(), data)

    def test_duplicate_status_cannot_hide_a_crossing_from_replay(self):
        self._add()
        with self.path.open("a") as f:
            f.write('{"id": "ll-0001", "status": "crossed", "status": "found"}\n')
        code, out = self._cli("replay", str(self.path))
        self.assertEqual(code, 1)
        self.assertIn("duplicate key", out)

    def test_non_finite_numbers_and_duplicate_keys_refused_on_write(self):
        self._add()
        before = self.path.read_bytes()
        for extra in (float("nan"), float("inf"), float("-inf"), {1: "a", "1": "b"}):
            with self.assertRaisesRegex(ValueError, "not plain JSON", msg=repr(extra)):
                lg.append_event({"id": "ll-0001", "status": "found", "extra": extra},
                                self.path, self.home, POLICY)
        self.assertEqual(self.path.read_bytes(), before)

    # --- the human co-sign is a real boolean ------------------------------------

    def test_non_boolean_joint_is_not_a_cosign(self):
        self.book.add("w", "identity", "flinch")
        before = self.path.read_bytes()
        for joint in ("false", "true", 1, [False], None):
            ev = {"id": "ll-0001", "status": "crossed", "crossing": "x", "proof": "y",
                  "proof_run": PROOF_RUN, "joint": joint}
            with self.assertRaisesRegex(ValueError, "not auto-crossed", msg=repr(joint)):
                lg.append_event(ev, self.path, self.home, POLICY)
            self.path.write_bytes(before + json.dumps(ev).encode() + b"\n")
            code, out = self._cli("replay", str(self.path))
            self.assertEqual(code, 1, joint)
            self.assertIn("not auto-crossed", out)
            self.assertNotIn("human co-signed", self._cli("list")[1])
            self.path.write_bytes(before)

    def test_api_refuses_a_non_boolean_joint(self):
        self.book.add("w", "identity", "flinch")
        before = self.path.read_bytes()
        marker = self.home / "ran"
        cmd = shlex.join([sys.executable, "-c", f"open({str(marker)!r}, 'w')"])
        for joint in ("false", "", 1, 0, None):
            with self.assertRaises(TypeError, msg=repr(joint)):
                self.book.cross("ll-0001", "x", joint=joint, proof_cmd=cmd)
            with self.assertRaises(TypeError, msg=repr(joint)):
                lg.cross_limit(self.book.load(), "ll-0001", "x", "y", joint=joint, policy=POLICY)
        self.assertFalse(marker.exists())
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(self.book.cross("ll-0001", "x", joint=True, proof_cmd=cmd)[0])

    # --- limit text -------------------------------------------------------------

    def test_new_limit_needs_text(self):
        for fields in ({}, {"limit": ""}, {"limit": "  "}, {"limit": None}, {"limit": 7}):
            ev = {"id": "ll-0001", "status": "found", "domain": "capability", "class": "tooling", **fields}
            with self.assertRaisesRegex(ValueError, "limit text", msg=repr(fields)):
                lg.append_event(ev, self.path, self.home, POLICY)
        self.assertEqual(self._cli("add", "--limit", " ", "--domain", "capability", "--class", "tooling")[0], 1)
        self.assertEqual(self.book.load(), [])

    def test_sparse_event_cannot_erase_limit_text(self):
        self._add("keep me")
        for blank in ("", None):
            with self.assertRaisesRegex(ValueError, "immutable"):
                lg.append_event({"id": "ll-0001", "status": "found", "limit": blank},
                                self.path, self.home, POLICY)
        lg.append_event({"id": "ll-0001", "status": "found"}, self.path, self.home, POLICY)
        cur = self.book.state()["ll-0001"]
        self.assertEqual((cur["limit"], cur["domain"], cur["class"]), ("keep me", "capability", "tooling"))
        self.assertIn("keep me", self.book.render())
        self.assertEqual(self.book.query(cls="tooling")[0]["limit"], "keep me")
        self.assertTrue(self.book.park("ll-0001", "later")[0])   # carries the text forward again
        self.assertEqual(self.book.load()[-1]["limit"], "keep me")
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)

    # --- the agent's own name ---------------------------------------------------

    def _critic(self, policy, by):
        self.book.policy = policy
        return self.book.cross("ll-0001", "x", proof_cmd=PASSING_CMD, load_bearing=True,
                               critic={"by": by, "verdict": "confirm"})

    def test_configured_names_match_in_any_case_or_punctuation(self):
        self._add()
        for name in ("My-Agent", "MY AGENT", "my_agent!", "(My.Agent)"):
            policy = replace(POLICY, self_identities=frozenset({name}))
            for by in ("my-agent", "MyAgent", "m.y agent", name):
                ok, _, msg = self._critic(policy, by)
                self.assertFalse(ok, (name, by))
                self.assertIn("not self", msg)
        self.assertTrue(self._critic(policy, "reviewer")[0])

    def test_empty_critic_refused_by_any_policy(self):
        self._add()
        for names in (frozenset(), frozenset({"bot"})):
            for by in ("", "   ", "...", "\u2063", None, 7):
                ok, _, msg = self._critic(replace(POLICY, self_identities=names), by)
                self.assertFalse(ok, (names, by))
                self.assertIn("not self", msg)

    # --- custom statuses --------------------------------------------------------

    def test_custom_status_obeys_every_crossing_rule(self):
        policy = replace(POLICY, statuses=(*POLICY.statuses, "solved"),
                         terminal=(*POLICY.terminal, "solved"))
        self.book.policy = policy
        self._add()
        self._add(cls="substrate")
        self.book.add("w", "identity", "flinch")
        proof = {"crossing": "x", "proof": "y", "proof_run": PROOF_RUN}

        def solve(lid, **fields):
            return lg.append_event({"id": lid, "status": "solved", **fields}, self.path, self.home, policy)

        for lid, fields, why in (
                ("ll-0001", {}, "no fake green"),
                ("ll-0001", {"crossing": "x", "proof": "y"}, "executable proof"),
                ("ll-0001", {**proof, "load_bearing": True}, "DECORRELATED"),
                ("ll-0002", proof, "never be crossed"),
                ("ll-0003", proof, "not auto-crossed")):
            with self.assertRaisesRegex(ValueError, why):
                solve(lid, **fields)
        solve("ll-0001", **proof)
        self.assertIn("1 crossed (1 command-checked)", self.book.render())
        with self.assertRaisesRegex(ValueError, "terminal"):
            solve("ll-0001", **proof)

    def test_incoherent_status_vocabularies_refused_at_construction(self):
        for bad in ({"statuses": (*POLICY.statuses, "solved")},        # a non-terminal crossing
                    {"terminal": ("substrate-hard", "parked")},        # crossed could be re-crossed
                    {"terminal": (*POLICY.terminal, "surfaced")},
                    {"terminal": (*POLICY.terminal, "found")},
                    {"found_status": "crossed"}, {"surfaced_status": "crossed"},
                    {"hard_status": "crossed"}, {"hard_status": "parked"},
                    {"self_identities": "agent"},
                    {"terminal": ("crossed", "substrate-hard")},       # parked could be reopened
                    {"terminal": ("crossed", "parked")}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                LimitPolicy(**bad)
        for role in POLICY.statuses:   # every role must be a known status
            with self.assertRaisesRegex(ValueError, "listed in statuses", msg=role):
                LimitPolicy(statuses=tuple(s for s in POLICY.statuses if s != role))

    def test_renamed_vocabulary_works_end_to_end(self):
        self.book.policy = LimitPolicy(
            statuses=("open", "crossed", "wall", "parked", "raised"),
            terminal=("crossed", "wall", "parked"),
            found_status="open", hard_status="wall", surfaced_status="raised")
        self.assertEqual(self._add()["status"], "open")
        self._add(cls="substrate")
        self.book.add("w", "identity", "flinch")
        self.assertTrue(self.book.note("ll-0001", "n")[0])
        self.assertTrue(self.book.cross("ll-0001", "x", proof_cmd=PASSING_CMD)[0])
        self.assertTrue(self.book.hard("ll-0002", "x")[0])
        self.assertTrue(self.book.cross("ll-0003", "x")[0])
        self.assertEqual([e["status"] for e in self.book.state().values()], ["crossed", "wall", "raised"])

    # --- locking ----------------------------------------------------------------

    def test_concurrent_processes_never_share_an_id_or_lose_a_write(self):
        self._add("shared")
        code = ("import sys; sys.path.insert(0, sys.argv[1])\n"
                "from antilarp import Ledger\n"
                "book = Ledger(sys.argv[2])\n"
                "for i in range(10):\n"
                "    book.add(f'{sys.argv[3]}-{i}', 'capability', 'tooling')\n"
                "    book.note('ll-0001', f'<{sys.argv[3]}-{i}>')\n")
        procs = [subprocess.Popen([sys.executable, "-c", code, str(REPO), str(self.path), str(n)])
                 for n in range(5)]
        self.assertEqual([p.wait(timeout=60) for p in procs], [0] * 5)
        wanted = {f"{n}-{i}" for n in range(5) for i in range(10)}
        state = self.book.state()
        self.assertEqual({e["limit"] for e in state.values()}, wanted | {"shared"})
        self.assertEqual(len(state), 51)
        for tag in wanted:
            self.assertIn(f"<{tag}>", state["ll-0001"]["note"])
        self.assertEqual(self._cli("replay", str(self.path))[0], 0)

    def test_id_is_allocated_under_the_lock(self):
        got = []
        with open(f"{self.path}.lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            t = threading.Thread(target=lambda: got.append(self._add("mine")))
            t.start()
            t.join(0.3)
            self.assertTrue(t.is_alive())   # waiting for the lock
            self.path.write_text(json.dumps(lg.add_limit([], "theirs", "capability", "tooling")) + "\n")
        t.join(10)
        self.assertEqual([e["id"] for e in got], ["ll-0002"])

    def test_crossing_is_revalidated_after_its_proof_command(self):
        # the command parks the limit, which also shows that the lock is not held while it runs
        self._add()
        cmd = shlex.join([sys.executable, "-c",
                          "import sys; sys.path.insert(0, sys.argv[1])\n"
                          "from antilarp import Ledger; Ledger(sys.argv[2]).park('ll-0001', 'x')",
                          str(REPO), str(self.path)])
        code, out = self._cli("cross", "ll-0001", "--crossing", "x", "--proof-cmd", cmd)
        self.assertEqual(code, 1)
        self.assertIn("terminal", out)
        self.assertEqual(self.book.state()["ll-0001"]["status"], "parked")

    def test_stale_id_cannot_replace_another_limit(self):
        stale = lg.add_limit([], "mine", "capability", "tooling")
        self._add("theirs")
        with self.assertRaisesRegex(ValueError, "immutable"):
            lg.append_event(stale, self.path, self.home, POLICY)
        self.assertEqual(self.book.state()["ll-0001"]["limit"], "theirs")

    # --- paths ------------------------------------------------------------------

    def test_relative_ledger_path(self):
        (self.home / "data").mkdir()
        old = os.getcwd()
        os.chdir(self.home)
        try:
            lg.Ledger("data/claims.jsonl").add("x", "capability", "tooling")
            self.assertTrue((self.home / "data" / "claims.jsonl").is_file())
            self.assertFalse((self.home / "data" / "data").exists())
            lg.Ledger("claims.jsonl", root="data").add("y", "capability", "tooling")
        finally:
            os.chdir(old)
        self.assertEqual(len(lg.Ledger(self.home / "data" / "claims.jsonl").load()), 2)


class PrivacyGateTests(unittest.TestCase):
    """The CI grep gate, run as written in the workflow file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        step = ci.split("- name: Privacy grep gate", 1)[1].split("run: |\n", 1)[1]
        self.script = textwrap.dedent(step.split("\n      - ", 1)[0])

    def _run(self, path=None):
        env = {**os.environ, "PATH": path or os.environ["PATH"]}
        p = subprocess.run(["/bin/bash", "-e", "-c", self.script], cwd=self.dir, env=env,
                           capture_output=True, text=True)
        return p.returncode, p.stdout

    def test_clean_tree_passes_and_a_match_fails(self):
        (self.dir / "a.md").write_text("nothing here\n")
        code, out = self._run()
        self.assertEqual(code, 0)
        self.assertIn("clean", out)
        (self.dir / "a.md").write_text("/" + "Users/someone/x\n")   # split: the gate scans this file
        code, out = self._run()
        self.assertEqual(code, 1)
        self.assertIn("PRIVACY GATE FAILED", out)

    def test_grep_error_fails_the_gate(self):
        fake = self.dir / "grep"
        for status in (2, 127):
            fake.write_text(f"#!/bin/sh\nexit {status}\n")
            fake.chmod(0o755)
            code, out = self._run(f"{self.dir}:{os.environ['PATH']}")
            self.assertNotEqual(code, 0, status)
            self.assertNotIn("clean", out)


if __name__ == "__main__":
    # Print a real stdout verdict last so a composed gate that shows a tool's last STDOUT
    # line surfaces the true pass/fail, not an incidental probe line.
    _runner = unittest.TextTestRunner(verbosity=1)
    _suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    _result = _runner.run(_suite)
    _ok = _result.wasSuccessful()
    print(f"test_firewall: {'PASS' if _ok else 'FAIL'} — {_result.testsRun} ledger-firewall "
          f"invariants ({len(_result.failures)} fail, {len(_result.errors)} error)")
    sys.exit(0 if _ok else 1)
