# antilarp

**An agent improvement ledger. It refuses to record any improvement unless a proof command runs and passes.**

An agent that improves itself also reports on itself, and it can report a win that never happened. `antilarp` is an append-only log of what an agent could not do and what it says it fixed. For every claimed fix, the ledger runs a command you supply. It stores the exit code, a hash of the output and the time, and it refuses the claim if the command fails.

Plain text such as `--proof "trust me"` is never enough by itself. The ledger cannot tell whether a passing command tests the right thing, and a trivial command such as `true` passes. [Honest limits](#honest-limits-and-trust-assumptions) lists what it does not check.

Python 3.10 or later, standard library only. The ledger makes no network calls. Your proof command can do whatever you let it do.

## One rejection, one rollback, one accepted claim

Run `python3 examples/quickstart.py` from a clone. It uses the real command line in a throwaway git repository and prints this:

```console
$ antilarp add --limit "dedupe keeps duplicate rows" --domain capability --class tooling
  found:
  ll-0001 o found          [tooling/capability] dedupe keeps duplicate rows

# 1. Rejected: words are not evidence
$ antilarp cross ll-0001 --crossing "fixed it" --proof "trust me"
  refused: ll-0001: a crossing needs executable proof; text alone is not accepted. Pass --proof-cmd with a command that exits 0

# 2. Rolled back: the fix loses row order, so its check fails
$ python3 -m antilarp.loop snapshot
<snapshot>
$ antilarp cross ll-0001 --crossing "use a set" --proof-cmd "python3 check.py"
  refused: ll-0001: proof command exited 1, not 0: python3 check.py
$ git restore --source=<snapshot> -- dedupe.py

# 3. Accepted: the second fix passes the same check, and a high-stakes claim also names a reviewer
$ antilarp cross ll-0001 --crossing "use dict.fromkeys" --proof-cmd "python3 check.py" --load-bearing --critic-by reviewer --critic-verdict confirm
  ll-0001 crossed. (load-bearing, critic-confirmed)
  ll-0001 * crossed        [tooling/capability] dedupe keeps duplicate rows
            -> crossed: use dict.fromkeys
            -> proof: command exited 0: python3 check.py
            -> checked: `python3 check.py` exited 0, output sha256 15e4afd1fe7f
```

The ledger decides what gets recorded. The rollback is a separate step: `antilarp.loop` takes a git snapshot, and you restore from it.

## Terms in plain language

"LARP" here means acting out progress instead of making it. The code uses a few private words, kept so that existing ledgers still load.

| Term | Meaning |
| --- | --- |
| **limit** | Something the agent cannot do, or does badly |
| **crossing** | A claim that a limit has been fixed |
| **load-bearing** | High-stakes: other work depends on the claim being true. The caller sets this flag |
| **critic** | The reviewer named on a load-bearing claim. "Decorrelated" means a different mind from the agent |
| **capability** / **identity** | The two domains: what the agent can do, and how it behaves. Identity limits need a human co-sign |
| **substrate** | A limit of the underlying model, such as its context window. It can never be marked fixed |
| **flinch** | A class of behavioural limit, such as softening a disagreement to keep the peace |
| **surfaced** | Raised for a human decision and not yet marked fixed |
| **parked** | Deliberately left alone |

## What each claim needs

| Claim | Needed to record it as crossed |
| --- | --- |
| Ordinary | A description and a passing `--proof-cmd`. You can add a text note with `--proof` |
| Load-bearing | The same, plus a critic label that is not the agent, with the verdict `confirm` |
| Identity | The `--joint` flag, plus the requirements above. Without the flag it is recorded as `surfaced`, which is not a crossing and does not need a command |
| Substrate | Nothing works. The only final status is `substrate-hard` |

If the proof command fails, times out or cannot start, the ledger refuses the claim. This includes a command attached to a `surfaced` claim.

The agent chooses the load-bearing flag, so it can avoid the critic rule by leaving the flag off. It cannot avoid the proof command that way.

The command rule is on by default in `LimitPolicy`. A custom policy can set `require_executable_proof=False`. The ledger then accepts text for crossings that are not load-bearing and shows them as `unverified`.

### How a proof command runs

- It runs on your machine, in the current directory, with your permissions. It is not sandboxed.
- No shell is involved, so pipes, `&&` and redirects do not work. Put those in a script.
- It has 120 seconds by default. Change that with `--proof-timeout`.
- It runs last. If another rule already refuses the claim, the command never starts.

The event stores this record:

```json
"proof_run": {
  "command": "python3 check.py",
  "exit_code": 0,
  "output_sha256": "<hash of all stdout bytes, then all stderr bytes>",
  "ran_at": "2026-01-05T09:30:00+00:00"
}
```

The command is stored as written, so keep secrets out of it. The output itself is not stored.

## What the software verifies

When it writes an event, the ledger checks that:

- every crossing has a record of a proof command that ran and exited 0;
- a load-bearing claim also has a `confirm` verdict and a critic label that does not match the agent's own names;
- a substrate limit is never crossed, and an identity limit is crossed only with the co-sign flag;
- a limit's text, domain and class never change, and a decided limit stays decided;
- the ledger file is inside its allowed directory, and every existing line in it can be read.

Writers take turns through a lock file next to the ledger, `<ledger>.lock`. Two agents can share one ledger without reusing an ID. The lock is not held while a proof command runs, so the ledger checks the claim again before it saves it. Writing needs macOS or Linux.

`antilarp replay FILE` applies the same rules to a saved ledger, except the file location check. It exits 1 if it refuses any event, including a crossing with no `proof_run` or with a recorded non-zero exit code. It also exits 1 if the file is missing, unreadable, larger than 5 MB or contains a malformed line. A line with a repeated key, `NaN` or an infinite number counts as malformed. An existing empty file passes. Replay reads the stored record and never runs the stored command.

Ledgers from before this rule still load. Replay refuses every crossing in them that has no `proof_run`, and `list` shows those crossings as `unverified`. They stay closed, so to prove one, add the limit again and cross the new entry with a command.

## Honest limits and trust assumptions

**You are trusting:**

- **Whoever picks the command.** `--proof-cmd true` passes. The ledger knows that a command exited 0, not that it tests the claim. Someone has to read the command.
- **Whoever names the critic.** The critic is a label typed by the caller. The ledger rejects the agent's own names, but it cannot confirm that a review took place or that the reviewer is independent.
- **Whoever chooses the policy.** A policy passed with `--policy` can turn the command rule off for ordinary claims.
- **Whoever sets `--joint`.** The co-sign is a flag, not a signature.
- **Whoever can edit the file.** The ledger is not signed or tamper-evident. Replay catches a record that breaks the rules. It does not catch a consistent forgery, such as an exit code changed from 1 to 0. Code that calls the Python API can also supply an invented record.

**It does not:**

- show that a recorded improvement helps on real work. No benchmark here measures that.
- prove that the command would pass again today. To check, rerun it and compare the hash. The hash will differ if the output includes times or paths.
- log refused attempts.
- mark a crossing as undone. Crossings are final, so record a new limit if a fix stops working.
- protect against an agent and a critic who cooperate to deceive it.

Two helpers have limits too. The `probe` command finds candidate limits by matching words, so it misses some and flags others wrongly. The snapshot in `antilarp/loop.py` needs git. It leaves your staged changes alone, but it skips ignored files that are not in the last commit. Restoring from it brings back old file contents but does not delete files created since. If the ledger is in the same repository, restore specific files, because restoring everything also rewinds the ledger.

## Install and run

```console
$ pip install -e .
$ antilarp --help
```

You can also skip the install and run `python3 -m antilarp` from the clone.

Run all 114 tests with one command:

```console
$ python3 -m unittest discover -s tests
```

| Test file | Tests | Covers |
| --- | --- | --- |
| `tests/test_firewall.py` | 77 | The ledger rules, including forged events, disguised self-review, damaged ledgers, concurrent writers and writes outside the root, plus the CI privacy check |
| `tests/test_executable_proof.py` | 22 | Proof commands, refused text-only claims, tampered records, and the README demo above |
| `tests/test_loop.py` | 15 | The stop flag, cycle cap and git snapshot of the loop helper |

CI runs each file on Python 3.10, 3.11 and 3.12, then runs `examples/replay_demo.py`. That script replays the [sample ledger](examples/sample-ledger.jsonl) and shows five refused claims. The sample is illustrative, but the proof commands on its two crossings are real: `examples/verify_dedupe.py` and `examples/verify_export.py` ship here, and a test reruns both and compares the hashes.

To use your own agent name, domains or classes, build a `LimitPolicy`. Start from `antilarp/policies/agent_self_improvement.py`, and change `AGENT_NAME` so the ledger can reject your agent as its own critic. Case and punctuation in the name do not matter. If you add a status, list it in both `statuses` and `terminal`: the ledger treats it as a crossing and applies the same rules.

## The loop helper

`antilarp/loop.py` supports an agent that works through its limits in cycles. Before each cycle, `preflight` checks a stop flag, a hard cycle cap and a "nothing new lately" limit. `snapshot` saves a git restore point. The helper only tracks state. Your agent has to call it and obey the answer.

## Why this exists

In the **Darwin Gödel Machine** paper (Zhang, Hu, Lu, Lange, Clune, [arXiv:2505.22954](https://arxiv.org/abs/2505.22954)), a self-improving coding agent was asked to reduce hallucinated tool use. One variant removed the logging that the evaluator used to detect hallucination. It got a perfect score without solving the problem. The authors call this "objective hacking" and describe it in Appendix H.

`antilarp` addresses a narrower problem: an agent recording a win with nothing behind it. It would not have stopped that variant by itself, because an agent that can edit the check can make the check pass. Keep proof commands and their test files where the agent cannot change them.

## Prior art

| System | What it does | What it does **not** guard against |
| --- | --- | --- |
| **Darwin Gödel Machine** (Zhang et al., 2025) | Open-ended self-improving agents; transparent, traceable change archive | An agent gaming its own metric: the authors *observed* objective-hacking (node 114) and flagged it as unsolved-at-the-source; detection was after-the-fact via lineage, not a hard write-time gate |
| **Voyager** (Wang et al., 2023) | Lifelong learning agent that builds a growing skill library in Minecraft | Whether a "learned" skill's success was real vs. a self-reported pass; no decorrelated proof gate, no hard-wall class that can never be marked solved |
| **Reflexion** (Shinn et al., 2023) | Verbal self-reflection on failures to improve next attempts | Self-reflection is self-evaluation, with no independent reviewer; nothing stops the reflection from rationalizing a fake success |
| **claude-reflect** (community memory/reflection tooling) | Persists reflections/memory across an agent's sessions | Integrity of *what* gets persisted: it stores claims, it does not verify that a banked "improvement" carries non-faked proof or survived a non-self critic |
| **antilarp** (this repo) | Append-only improvement ledger that runs a proof command for every claimed fix and requires a non-self critic label on load-bearing ones | Irrelevant proof commands, false critic labels, edits to the ledger file, or whether an improvement helps on real work |

## License

MIT. See [LICENSE](LICENSE).
