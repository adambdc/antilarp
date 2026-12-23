# What the firewall refuses (reproduced live)

These are not assertions in prose — they are the firewall doing its job. Run:

```
python3 examples/replay_demo.py
```

The first half folds `examples/sample-ledger.jsonl` through the real `validate()` and
prints the accepted crossings. The load-bearing one carries a proof command record and a
critic confirm. The second half attempts five unsupported crossings against a
throwaway ledger; each is **refused** by the same validator that gates every real write.

### 1. You cannot bank "I exceeded my substrate"

A `substrate`-class limit (the configured `hard_class`) can never be recorded as
`crossed`. Its only honest terminal is `substrate-hard`.

```
REFUSED  substrate recorded as crossed
         -> firewall: ll-0001: a substrate-class limit can never be crossed (anti-LARP); use the hard terminal
```

### 2. You cannot quietly cross an identity-class limit

A limit in a `joint_required` domain (`identity`) cannot be auto-crossed. Without an
explicit human co-sign (`joint=True`) it is recorded `surfaced`, not `crossed`.

```
REFUSED  identity crossed without joint co-sign
         -> firewall: ll-0002: domain 'identity' is not auto-crossed; surface it, or cross with joint=True (a human co-sign)
```

### 3. A load-bearing crossing needs a decorrelated second mind

A consequential (`load_bearing`) crossing is refused unless a non-self, named critic
returns `verdict: confirm`. A model cannot reliably check itself.

```
REFUSED  load-bearing crossing with no decorrelated critic
         -> ll-0003: a load-bearing crossing needs a DECORRELATED critic, not self — get a verdict from a second mind, then cross with --critic-by <a non-self, named second party> --critic-verdict confirm
```

### 4. "Trust me" is not proof of a load-bearing claim

A load-bearing crossing needs a command that the ledger runs itself. Text is refused even
with a critic confirm.

```
REFUSED  load-bearing crossing proved by "trust me"
         -> ll-0003: a load-bearing crossing needs executable proof; text alone is not accepted. Pass --proof-cmd with a command that exits 0
```

### 5. A failing proof command refuses any crossing

This applies whether or not the claim is load-bearing.

```
REFUSED  crossing whose proof command fails
         -> ll-0003: proof command exited 1, not 0: <command>
```

The honest residual: the critic's `by` label is self-reported. A non-self-*looking*
forged label (`by="gpt"` with no real second model) is the author's to make, like a
hand-edit — the gate is a speed bump, not a cryptographic attestation. The
ledger also cannot tell whether a passing command tests the right thing. See "Honest limits
and trust assumptions" in the README.
