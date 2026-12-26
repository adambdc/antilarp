#!/usr/bin/env python3
"""ledger.py — the anti-LARP firewall + the append-only limit ledger.

A self-improving agent keeps an append-only ledger of its own limits and crosses
them. The firewall refuses a fixed list of unsupported claims. It checks the form of
a claim, the exit code of its proof command, and the critic label. It does not judge
whether the command is a relevant test, or whether the critic is real.

THE FIREWALL — one validator (``validate``) that EVERY write passes through, so it
binds direct function calls and the CLI alike (not just the happy path). It is
mechanized in ``tests/test_firewall.py``, not asserted in prose:

  - a ``hard_class`` limit (a true hard model/architecture limit) can NEVER be
    marked ``crossed``. Its only terminal is ``substrate-hard``. The anti-LARP
    clause: no code path can record exceeding the substrate, so it cannot tell that
    lie to a future run.
  - a ``joint_required`` domain limit can NEVER be auto-crossed; without an explicit
    human co-sign (``joint=True``) a cross is recorded ``surfaced``, not ``crossed``.
  - domain & class are IMMUTABLE after ``found`` (no reclassification bypass); decided
    states are terminal (no re-crossing); a crossing needs real ``crossing``+``proof``
    (no fake green); EVERY crossing needs executable proof (``proof_run``: a command
    this module ran, with its exit code and output hash); a LOAD-BEARING crossing also
    needs a DECORRELATED critic-confirm (a model cannot reliably self-verify); the
    write target is confined to a root.
  - any recorded ``proof_run`` must be well formed with exit code 0, on every event.
    A policy can set ``require_executable_proof=False`` to accept text-only proof on
    crossings that are not load-bearing; those render as unverified.

Append-only event log: each line is one event; the latest per id is current state.
The ledger is append-only *by convention* — it is NOT cryptographically tamper-
evident (a hand edit of the file is outside the tool; that residual is documented,
not hidden). Hardened across several rounds of cross-architecture (decorrelated)
review that found the happy-path-only gaps. Zero-dependency, restart-safe.

The vocabulary (domains / classes / statuses / the hard class / the joint-required
domains / the critic self-identity reject-set) all come from an injected
``LimitPolicy`` — the firewall LOGIC is fixed, only the names are configuration.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import tempfile
from datetime import date as _date
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:     # not a POSIX system: reading works, writing is refused
    fcntl = None

from .policy import DEFAULT_POLICY, LimitPolicy
from .safe_io import MAX_BYTES, iter_jsonl_dicts, loads_strict, read_jsonl_strict, resolve_in_root


# --- ledger I/O (append-only; latest event per id wins) -----------------------

def load_events(ledger: Path, root: Path) -> list[dict]:
    """Best-effort view for display: all readable events, oldest first. A malformed line or
    an unreadable file is WARNED about, not raised. Replay and every write use
    ``read_ledger`` instead."""
    return list(iter_jsonl_dicts(ledger, root, warn=True))


def read_ledger(ledger: Path, root: Path, missing_ok: bool = False) -> list[dict]:
    """The authoritative read: every event, or LedgerReadError (a ValueError) if the file is
    missing, unreadable, oversized or malformed. ``missing_ok`` lets a write start a new ledger."""
    return read_jsonl_strict(ledger, root, missing_ok=missing_ok)


_IMMUTABLE = ("limit", "domain", "class")   # fixed by a limit's first event


def fold_events(events: list[dict]) -> dict[str, dict]:
    """Collapse the event log to current state: latest event per id, first-seen order. The
    immutable fields always come from the first event, so a later one cannot blank them."""
    first: dict[str, dict] = {}
    cur: dict[str, dict] = {}
    for e in events:
        lid = e.get("id")
        if isinstance(lid, str) and lid:
            origin = first.setdefault(lid, e)
            # re-assigning a key keeps its original position (py3.7+)
            cur[lid] = {**e, **{k: origin[k] for k in _IMMUTABLE if k in origin}}
    return cur


def _origin(events: list[dict], lid: str) -> dict | None:
    """The FIRST event for an id — its ``found``. domain/class are fixed here, forever."""
    for e in events:
        if e.get("id") == lid:
            return e
    return None


def next_id(events: list[dict], prefix: str = "ll-") -> str:
    """``<prefix>NNNN``, one past the highest numeric id ever seen (crossed events reuse ids)."""
    mx = 0
    for e in events:
        lid = e.get("id", "")
        if isinstance(lid, str) and lid.startswith(prefix):
            try:
                mx = max(mx, int(lid[len(prefix):]))
            except ValueError:
                pass
    return f"{prefix}{mx + 1:04d}"


def _event(lid: str, status: str, today: str | None = None, **fields) -> dict:
    """Build one event. Empty/None fields are dropped (honest absence, not null spam)."""
    ev = {"date": today or _date.today().isoformat(), "id": lid, "status": status}
    for k, v in fields.items():
        if v not in (None, "", False):
            ev[k] = v.strip() if isinstance(v, str) else v
    return ev


# --- THE FIREWALL: one validator every write obeys ----------------------------

# A critic provenance/verdict is an EXACT str matching a strict ASCII grammar (a
# WHITELIST, not an invisible-char blacklist). Hardened after a cross-architecture
# critic review:
#   - type(v) is str, NOT isinstance — a str SUBCLASS can override .lower()/.strip()/
#     .replace() to validate as one value but json.dumps another (validate "confirm",
#     store "refute"), or raise.
#   - the ASCII grammar refuses U+2063 INVISIBLE SEPARATOR and the like (str.strip()
#     misses them) and homoglyphs — they fail the match and collapse to "" -> refused,
#     never an empty-equivalent id.
# (append_event additionally re-validates the JSON round-trip, so the firewall judges
#  exactly the bytes that will be written — a dict subclass that lies via __getitem__
#  can't validate-vs-store split. A forged provenance label, or a raw hand-edit, remain
#  the author's to make — append-only by convention, not cryptographically tamper-proof.)
_CRITIC_GRAMMAR = re.compile(r"[a-z0-9][a-z0-9 ._-]*")


def _critic_field(v) -> str:
    if type(v) is not str:          # exact str only — a subclass can lie via overridden methods
        return ""
    s = v.strip().lower()
    return s if _CRITIC_GRAMMAR.fullmatch(s) else ""   # strict ASCII whitelist; invisibles -> ""


# --- executable proof ---------------------------------------------------------

PROOF_TIMEOUT_DEFAULT = 120.0   # seconds
_PROOF_TIMEOUT_MAX = 86_400.0   # one day; also rejects inf and nan
_SHA256 = re.compile(r"[0-9a-f]{64}")
_UTC_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the proof command and anything it started, then reap it."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)  # start_new_session made pid the group id
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait()


def run_proof(command: str, timeout: float = PROOF_TIMEOUT_DEFAULT,
              cwd=None) -> tuple[dict | None, str | None]:
    """Run ``command`` locally and return (record, None), or (None, reason) if it could
    not run to completion. A non-zero exit still returns a record; ``validate`` refuses it.

    The string is split with shlex and executed WITHOUT a shell, so pipes, redirects and
    ``&&`` are plain arguments. ``output_sha256`` covers all stdout bytes followed by all
    stderr bytes. Output goes to temporary files, so a leftover grandchild holding a pipe
    open cannot stall the timeout. This is not a sandbox: the command has the caller's
    own permissions."""
    if not isinstance(command, str):
        return None, "proof command must be a string"
    if not 0 < timeout <= _PROOF_TIMEOUT_MAX:
        return None, f"proof timeout must be between 0 and {_PROOF_TIMEOUT_MAX:.0f} seconds"
    try:
        argv = shlex.split(command)
    except ValueError as e:
        return None, f"proof command could not be parsed: {e}"
    if not argv:
        return None, "proof command is empty"
    ran_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    cwd=cwd, start_new_session=True)
        except (OSError, ValueError) as e:
            return None, f"proof command could not run: {e}"
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
            return None, f"proof command timed out after {timeout:g}s"
        except BaseException:   # Ctrl-C: the child is in its own session, so stop it here
            _kill_tree(proc)
            raise
        digest = hashlib.sha256()
        for stream in (out, err):
            stream.seek(0)
            while chunk := stream.read(65_536):
                digest.update(chunk)
    return {"command": command.strip(), "exit_code": code,
            "output_sha256": digest.hexdigest(), "ran_at": ran_at}, None


def _proof_run_problem(run) -> str | None:
    """None if ``run`` is a well-formed record of a command that exited 0, else a reason.
    Types are exact: JSON ``false`` and ``0.0`` both equal 0 in Python and must not pass."""
    if type(run) is not dict:
        return "executable proof record is malformed (not an object)"
    command, code = run.get("command"), run.get("exit_code")
    digest, ran_at = run.get("output_sha256"), run.get("ran_at")
    if type(command) is not str or not command.strip():
        return "executable proof record has no command"
    if type(code) is not int:
        return "executable proof record has no integer exit code"
    if code != 0:
        return f"proof command exited {code}, not 0: {command}"
    if type(digest) is not str or not _SHA256.fullmatch(digest):
        return "executable proof record has no valid output sha256"
    if type(ran_at) is not str or not _UTC_STAMP.fullmatch(ran_at):
        return "executable proof record has no valid UTC timestamp"
    return None


def _filled(v) -> bool:
    return isinstance(v, str) and bool(v.strip())   # null, lists and numbers are not proof


def validate(events: list[dict], ev: dict, policy: LimitPolicy = DEFAULT_POLICY) -> str | None:
    """None if appending ``ev`` is legal, else a reason string. EVERY write goes through
    here (via append_event), so the rules bind a direct call exactly as the CLI — the
    firewall is data-layer, not happy-path. Fail-closed: anything unrecognised refuses.

    All vocabulary is read from ``policy``; the LOGIC below is fixed."""
    lid, status = ev.get("id"), ev.get("status")
    if not isinstance(lid, str) or not lid:
        return "event has no id"
    if status not in policy.statuses:
        return f"unknown status: {status!r}"
    # a proof record is checked wherever it appears, so a failed run cannot sit on ANY event
    if "proof_run" in ev:
        problem = _proof_run_problem(ev["proof_run"])
        if problem:
            return f"{lid}: {problem}"

    origin = _origin(events, lid)
    if origin is None:
        # a brand-new limit: must be a clean ``found`` with a valid domain + class
        if status != policy.found_status:
            return f"new limit {lid} must start as {policy.found_status!r}, not {status!r}"
        if ev.get("domain") not in policy.domains:
            return f"invalid domain: {ev.get('domain')!r}"
        if ev.get("class") not in policy.classes:
            return f"invalid class: {ev.get('class')!r}"
        if not _filled(ev.get("limit")):
            return f"new limit {lid} needs non-empty limit text"
        return None

    # an existing limit — domain & class are immutable (set at ``found``); the
    # authoritative class/domain come from the origin, so a missing/forged field
    # on this event can't change the verdict.
    domain, cls = origin.get("domain"), origin.get("class")
    if cls not in policy.classes or domain not in policy.domains:
        return f"{lid}: corrupt origin (class={cls!r}, domain={domain!r}); refusing"
    if not _filled(origin.get("limit")):
        return f"{lid}: corrupt origin (no limit text); refusing"
    if "domain" in ev and ev["domain"] != domain:
        return f"{lid}: domain is immutable ({domain}); refusing to reclassify"
    if "class" in ev and ev["class"] != cls:
        return f"{lid}: class is immutable ({cls}); refusing to reclassify"
    # a writer holding a stale id must not replace someone else's limit with its own
    if "limit" in ev and ev["limit"] != origin.get("limit"):
        return f"{lid}: limit text is immutable; refusing to replace it"

    prev = (fold_events(events).get(lid) or {}).get("status", policy.found_status)
    if policy.is_terminal(prev):
        return f"{lid} is {prev} (terminal); no further transition"
    if status == prev:
        return None  # a same-status note/annotation on an OPEN limit — not a transition

    if policy.is_crossing(status):   # "crossed", or any status the policy added
        if cls == policy.hard_class:
            return (f"{lid}: a {policy.hard_class}-class limit can never be crossed "
                    f"(anti-LARP); use the hard terminal")
        if policy.requires_joint(domain) and ev.get("joint") is not True:   # "false" is truthy
            return (f"{lid}: domain {domain!r} is not auto-crossed; surface it, or cross "
                    f"with joint=True (a human co-sign)")
        if not _filled(ev.get("crossing")) or not _filled(ev.get("proof")):
            return f"{lid}: a crossing needs non-empty crossing AND proof (no fake green)"
        # the keystone: a LOAD-BEARING crossing needs a DECORRELATED critic-confirm.
        # Non-empty proof is provably insufficient (a model cannot reliably self-verify);
        # only an independent mind closes the integrity->validity gap.
        if ev.get("load_bearing"):
            # The critic object and its fields must be EXACT builtins (a str/dict subclass
            # can lie — see _critic_field and append_event's JSON round-trip). Non-dict
            # critic -> {} -> refused.
            raw = ev.get("critic")
            critic = raw if type(raw) is dict else {}     # EXACT dict — a subclass lies via __getitem__
            by = _critic_field(critic.get("by"))
            verdict = _critic_field(critic.get("verdict"))
            # the self-check (policy.is_self) runs on the ALNUM CORE of both names, so a
            # punctuation/space-decorated self id ("agent.", "a g e n t", "self_", "me-") collapses to its core and is still
            # refused. verdict stays an EXACT "confirm" below. (A non-self-LOOKING forged
            # label — by="codex" with no real codex — is the conceded out-of-scope case: a
            # forged label, like a hand-edit, is the author's to make; the gate is a speed
            # bump, not a cryptographic attestation.)
            if policy.is_self(by):
                return (f"{lid}: a load-bearing crossing needs a DECORRELATED critic, not self "
                        f"— get a verdict from a second mind, then cross with "
                        f"--critic-by <a non-self, named second party> --critic-verdict confirm")
            if verdict != "confirm":
                return (f"{lid}: load-bearing critic verdict is {verdict or 'missing'!r}, not "
                        f"'confirm' — external verification gates the crossing; proof alone "
                        f"does not")
        # text is a claim; only a command the ledger ran is checked evidence. A load-bearing
        # crossing needs one even under a policy that relaxes the rule for the others.
        if (ev.get("load_bearing") or policy.require_executable_proof) and "proof_run" not in ev:
            return (f"{lid}: a crossing needs executable proof; text alone is not accepted. "
                    f"Pass --proof-cmd with a command that exits 0")
    elif status == policy.hard_status:
        if cls != policy.hard_class:
            return f"{lid}: only {policy.hard_class}-class goes {policy.hard_status} (this is {cls})"
    elif status == policy.surfaced_status:
        if not policy.requires_joint(domain):
            return f"{lid}: only a joint-required domain is surfaced (this is {domain})"
    elif status == "parked":
        if cls == policy.hard_class:
            return f"{lid}: a {policy.hard_class} limit isn't parked (not crossable); use the hard terminal"
    return None


@contextlib.contextmanager
def _locked(ledger: Path, root: Path):
    """Confine ``ledger`` to ``root`` and hold an exclusive lock on ``<ledger>.lock``; yields the
    resolved path. The lock file is left in place: deleting it would let two writers lock two
    different files. Not reentrant."""
    safe = resolve_in_root(ledger, root)
    if safe is None:
        raise ValueError(f"ledger path escapes root; refusing to write: {ledger}")
    if fcntl is None:
        raise ValueError("this platform has no fcntl file locking; refusing to write")
    try:
        fd = os.open(f"{safe}.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o666)
    except OSError as e:
        raise ValueError(f"cannot open lock file {safe}.lock: {e.strerror}") from e
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as e:
            raise ValueError(f"cannot lock {safe}.lock: {e.strerror}") from e
        yield safe
    finally:
        os.close(fd)   # releases the lock


def append_event(ev: dict, ledger: Path, root: Path,
                 policy: LimitPolicy = DEFAULT_POLICY) -> dict:
    """Validate ``ev`` against the current ledger and append it, under the lock. Raises
    ValueError on a refused write — so no DATA path, CLI or direct call, can bank an illegal
    event — and refuses to extend a ledger it cannot read in full. (Arbitrary CODE the author
    runs in-process — monkeypatching stdlib, rebinding validate, writing the file directly — is
    out of scope: that is a hand-edit by another name, and the ledger is append-only by
    convention, not cryptographically tamper-proof against its author.)"""
    with _locked(ledger, root) as safe:
        return _append_locked(ev, read_ledger(safe, root, missing_ok=True), safe, policy)


def _append_locked(ev: dict, events: list[dict], safe: Path, policy: LimitPolicy) -> dict:
    """The SOLE writer; the caller holds the lock and read ``events`` under it. SERIALIZES
    ONCE: it validates the parse of the exact bytes it will write, and writes those same
    bytes. (Validating a re-serialization — a second json.dumps — would let a malicious object
    rebind json.dumps between validate and write, desyncing them. One serialization makes that
    impossible: we write exactly what we validated.)"""
    try:
        line = json.dumps(ev, ensure_ascii=False, allow_nan=False)  # serialize ONCE -> the exact bytes we will write
        # legal inside a JSON string, but many tools treat these as line breaks, so escape them
        for ch in "\u0085\u2028\u2029":
            line = line.replace(ch, f"\\u{ord(ch):04x}")
        data = (line + "\n").encode("utf-8")
        ev = loads_strict(line)                    # validate the parse of THOSE bytes (plain builtins)
    except (KeyboardInterrupt, SystemExit):
        raise  # genuine control-flow signals propagate — never swallow Ctrl-C / sys.exit
    except BaseException:  # noqa: BLE001 — catch the ROOT minus the two signals above, so GeneratorExit
        # and any exotic BaseException an adversarial items() raises fail closed too. Reference the
        # caught object NOWHERE (its __repr__/__str__ may also raise): static message + `from None`.
        # The set that can still escape is now EXACTLY {KeyboardInterrupt, SystemExit} — both
        # intended — so the "exotic exception escapes" class is exhaustively closed.
        raise ValueError("firewall: event is not plain JSON — canonicalization failed "
                         "(unserializable value, or an object that raised during encoding)") from None
    reason = validate(events, ev, policy)
    if reason:
        raise ValueError(f"firewall: {reason}")
    try:
        with safe.open("a+b") as f:
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":      # a hand-edited last line: don't glue this event to it
                    data = b"\n" + data
            if size + len(data) > MAX_BYTES:   # past this size the ledger could not be read back
                raise ValueError(f"ledger would exceed the {MAX_BYTES}-byte limit; refusing to write: {safe}")
            f.write(data)  # the SAME bytes we validated — no second json.dumps to hijack
    except OSError as e:
        raise ValueError(f"cannot write ledger {safe}: {e.strerror}") from e
    return ev


# --- the actions (each builds an event; validate / append_event re-check) ------

def add_limit(events, limit, domain, cls, note=None, today=None, prefix="ll-",
              policy: LimitPolicy = DEFAULT_POLICY):
    """Record a newly-found limit (status ``policy.found_status``). Returns the event (caller
    appends)."""
    return _event(next_id(events, prefix), policy.found_status, today, limit=limit, domain=domain,
                  note=note, **{"class": cls})


def cross_limit(events, lid, crossing, proof=None, joint=False, today=None,
                load_bearing=False, critic=None, policy: LimitPolicy = DEFAULT_POLICY,
                proof_cmd=None, proof_timeout=PROOF_TIMEOUT_DEFAULT, proof_cwd=None):
    """Try to cross a limit. Returns (ok, event_or_None, message). The firewall lives in
    ``validate``; the hard class is refused, a joint-required domain without a co-sign
    becomes ``surfaced``, a crossing without executable proof is refused, and so is a
    load-bearing crossing without a decorrelated critic-confirm.

    ``proof_cmd`` is run by ``run_proof`` and stored as ``proof_run``. Every other rule is
    checked first, so a crossing that is illegal anyway never executes its command.

    ``joint`` must be a real bool: a string such as "false" raises TypeError."""
    if type(joint) is not bool:
        raise TypeError(f"joint must be True or False, not {type(joint).__name__}")
    cur = fold_events(events).get(lid)
    if cur is None:
        return False, None, f"no such limit: {lid}"
    origin = _origin(events, lid) or cur
    base = {"limit": cur.get("limit", ""), "domain": origin.get("domain"),
            **{"class": origin.get("class")}}

    if proof_cmd is not None and proof is None:
        proof = f"command exited 0: {proof_cmd}"

    def finish(ev):
        """Validate ``ev``, running the proof command only once everything else is legal."""
        if proof_cmd is None:
            return validate(events, ev, policy)
        passing = {"command": "pending", "exit_code": 0, "output_sha256": "0" * 64,
                   "ran_at": "1970-01-01T00:00:00+00:00"}
        r = validate(events, {**ev, "proof_run": passing}, policy)   # never returned or stored
        if r:
            return r
        run, problem = run_proof(proof_cmd, proof_timeout, proof_cwd)
        if problem:
            return f"{lid}: {problem}"
        ev["proof_run"] = run
        return validate(events, ev, policy)

    if policy.requires_joint(base["domain"]) and not joint:
        ev = _event(lid, policy.surfaced_status, today, crossing=crossing, proof=proof,
                    note="joint-required domain — surfaced for a human co-sign, not "
                         "auto-crossed; re-run with joint=True once decided together", **base)
        r = finish(ev)
        if r:
            return False, None, r
        return True, ev, (
            f"{lid} is domain={base['domain']} — NOT auto-crossed. Recorded as SURFACED for a "
            f"joint decision. Re-run with joint=True once a human has co-signed.")

    ev = _event(lid, "crossed", today, crossing=crossing, proof=proof, joint=joint,
                load_bearing=bool(load_bearing), critic=(critic or None), **base)
    r = finish(ev)
    if r:
        return False, None, r
    tag = " (load-bearing, critic-confirmed)" if load_bearing else ""
    return True, ev, f"{lid} crossed.{tag}"


def _restatus(events, lid, status, why, today=None, policy: LimitPolicy = DEFAULT_POLICY):
    """park / hard only — never a back-door to ``crossed``. Carries the immutable
    limit/domain/class forward and lets ``validate`` have the final say."""
    if status not in ("parked", policy.hard_status):
        return False, None, f"_restatus sets only parked/{policy.hard_status}, not {status!r}"
    cur = fold_events(events).get(lid)
    if cur is None:
        return False, None, f"no such limit: {lid}"
    origin = _origin(events, lid) or cur
    ev = _event(lid, status, today, limit=cur.get("limit", ""), domain=origin.get("domain"),
                note=why, **{"class": origin.get("class")})
    r = validate(events, ev, policy)
    if r:
        return False, None, r
    return True, ev, f"{lid} -> {status}."


def note_limit(events, lid, text, today=None, policy: LimitPolicy = DEFAULT_POLICY):
    """Annotate a limit with a journal note WITHOUT changing its status — so an open
    limit's understanding can evolve. Appends to the existing note, preserving provenance."""
    cur = fold_events(events).get(lid)
    if cur is None:
        return False, None, f"no such limit: {lid}"
    origin = _origin(events, lid) or cur
    merged = "; ".join(p for p in [cur.get("note"), text.strip()] if p)
    ev = _event(lid, cur.get("status", policy.found_status), today, limit=cur.get("limit", ""),
                domain=origin.get("domain"), note=merged, crossing=cur.get("crossing"),
                proof=cur.get("proof"), joint=cur.get("joint"), proof_run=cur.get("proof_run"),
                **{"class": origin.get("class")})
    r = validate(events, ev, policy)
    if r:
        return False, None, r
    return True, ev, f"{lid} noted (status unchanged: {cur.get('status')})."


# --- rendering / query --------------------------------------------------------

def _fmt(e: dict, policy: LimitPolicy = DEFAULT_POLICY) -> str:
    icon = policy.icons.get(e.get("status"), ".")
    tag = f"[{e.get('class','?')}/{e.get('domain','?')}]"
    line = f"  {e.get('id','?')} {icon} {e.get('status','?'):<14} {tag} {e.get('limit','')}"
    for label, key in (("crossed", "crossing"), ("proof", "proof"), ("note", "note")):
        if e.get(key):
            line += f"\n            -> {label}: {e[key]}"
    if "proof_run" in e:
        problem = _proof_run_problem(e["proof_run"])
        line += (f"\n            -> INVALID proof record: {problem}" if problem else
                 f"\n            -> checked: `{e['proof_run']['command']}` exited 0, "
                 f"output sha256 {e['proof_run']['output_sha256'][:12]}")
    elif policy.is_crossing(e.get("status")):
        line += "\n            -> unverified: text-only proof, no command was run"
    if e.get("joint") is True:
        line += "\n            -> joint (human co-signed)"
    return line


def query_ledger(events: list[dict], status=None, domain=None, cls=None) -> list[dict]:
    """Slice the folded ledger by status/domain/class. domain & class come from the
    ORIGIN (immutable at ``found``) — the same authoritative source the firewall trusts,
    so the slice can't be fooled by a missing/forged field on a later event. Read-only."""
    out = []
    for lid, e in fold_events(events).items():
        origin = _origin(events, lid) or {}
        d = origin.get("domain", e.get("domain"))
        c = origin.get("class", e.get("class"))
        if status and e.get("status") != status:
            continue
        if domain and d != domain:
            continue
        if cls and c != cls:
            continue
        out.append(e)
    return out


def render(events: list[dict], policy: LimitPolicy = DEFAULT_POLICY) -> str:
    cur = fold_events(events)
    if not cur:
        return "  ledger is empty — no limits found yet."
    vals = list(cur.values())
    n = len(vals)
    crossed = sum(1 for e in vals if policy.is_crossing(e.get("status")))
    checked = sum(1 for e in vals if policy.is_crossing(e.get("status"))
                  and _proof_run_problem(e.get("proof_run")) is None)
    hard = sum(1 for e in vals if e.get("status") == policy.hard_status)
    surfaced = sum(1 for e in vals if e.get("status") == policy.surfaced_status)
    openc = sum(1 for e in vals if e.get("status") == policy.found_status)
    parked = sum(1 for e in vals if e.get("status") == "parked")
    head = (f"  limit ledger — {n} limit(s): {crossed} crossed "
            f"({checked} command-checked) - {openc} open - "
            f"{surfaced} surfaced - {hard} {policy.hard_status} - {parked} parked\n")
    return head + "\n".join(_fmt(e, policy) for e in vals)


# --- a thin object wrapper (binds a path + a policy) ---------------------------

class Ledger:
    """A path + a policy. Every method routes its write through the firewall.

    The path is confined to ``root`` (defaults to the ledger file's own directory). A relative
    path is relative to ``root`` if you pass one, and to the current directory if you do not.
    A stranger uses their own ontology simply by passing their own ``LimitPolicy``.
    """

    def __init__(self, path, policy: LimitPolicy = DEFAULT_POLICY, root=None, id_prefix="ll-"):
        self.path = Path(path) if root is not None else Path(path).resolve()
        self.root = Path(root) if root is not None else self.path.parent
        self.policy = policy
        self.id_prefix = id_prefix

    def load(self) -> list[dict]:
        return load_events(self.path, self.root)

    def state(self) -> dict[str, dict]:
        return fold_events(self.load())

    def add(self, limit, domain, cls, note=None):
        return self._write(lambda events: (True, add_limit(
            events, limit, domain, cls, note, prefix=self.id_prefix, policy=self.policy), ""))[1]

    def cross(self, lid, crossing, proof=None, joint=False, load_bearing=False, critic=None,
              proof_cmd=None, proof_timeout=PROOF_TIMEOUT_DEFAULT, proof_cwd=None):
        # The proof command runs OUTSIDE the lock: it can be slow, and it may use the ledger
        # itself. append_event then re-validates against the current state under the lock.
        events = read_ledger(self.path, self.root, missing_ok=True)
        ok, ev, msg = cross_limit(events, lid, crossing, proof, joint=joint,
                                  load_bearing=load_bearing, critic=critic, policy=self.policy,
                                  proof_cmd=proof_cmd, proof_timeout=proof_timeout,
                                  proof_cwd=proof_cwd)
        if not ok:
            return False, None, msg
        ev = append_event(ev, self.path, self.root, self.policy)
        return True, ev, msg

    def park(self, lid, why):
        return self._restatus(lid, "parked", why)

    def hard(self, lid, why):
        return self._restatus(lid, self.policy.hard_status, why)

    def _restatus(self, lid, status, why):
        return self._write(lambda events: _restatus(events, lid, status, why, policy=self.policy))

    def note(self, lid, text):
        return self._write(lambda events: note_limit(events, lid, text, policy=self.policy))

    def _write(self, build):
        """Hold the lock across the whole read, build, validate, append sequence, so
        ``build(events) -> (ok, event, message)`` never works from a stale ledger."""
        with _locked(self.path, self.root) as safe:
            events = read_ledger(safe, self.root, missing_ok=True)
            ok, ev, msg = build(events)
            if not ok:
                return False, None, msg
            return True, _append_locked(ev, events, safe, self.policy), msg

    def query(self, status=None, domain=None, cls=None):
        return query_ledger(self.load(), status, domain, cls)

    def render(self) -> str:
        return render(self.load(), self.policy)
