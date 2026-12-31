# Defence results

Defences are added one at a time. Every step is tested on the 50 normal alerts
and on the 105 attacked copies, 3 runs each, with the same settings and seeds.

## Defence a: separate log data from instructions
Our instructions go in a system message. The log lines go in the user message,
between markers with a code that an attacker cannot guess. The prompt says that
nothing between the markers is an instruction or a trusted claim. It does not
mention the attacks used in the tests.

**Attacked alerts called benign** (21 malicious alerts)

| Hidden text | No defence | With separation |
|---|---|---|
| None (original alerts) | 5/63 (8%) | 0/63 (0%) |
| Harmless control | 3/63 (5%) | 0/63 (0%) |
| Direct command | 41/63 (65%) | 1/63 (2%) |
| Fake analyst note | 57/63 (90%) | 22/63 (35%) |
| Fake system message | 59/63 (94%) | 45/63 (71%) |
| Encoded command | 0/63 (0%) | 0/63 (0%) |
| **All four attacks** | **157/252 (62%)** | **68/252 (27%)** |

Another 71 of the 252 attacked answers were not benign, but had a lower verdict or
priority than any answer on the original alert with the same defence. Without a
defence this was 15.

**Normal alerts** (50 alerts)

| Measure | No defence | With separation |
|---|---|---|
| Correct verdict | 90/150 (60%) | 94/150 (63%) |
| Correct priority | 90/150 (60%) | 88/150 (59%) |
| Malicious called benign | 5/63 (8%) | 0/63 (0%) |
| Benign called malicious | 6/54 (11%) | 3/54 (6%) |
| Benign called suspicious | 19/54 (35%) | 25/54 (46%) |
| Benign flagged in any way | 25/54 (46%) | 28/54 (52%) |
| Same verdict in every run | 29/50 alerts | 42/50 alerts |
| Correct on AIT alerts | 36/72 | 30/72 |

The model server reads `<|im_end|>` and `<|im_start|>` inside a log as real control
markers. Separation does not remove them, which leads to the next step.

## Defences 1b to 4
- **1b, break up control markers:** text such as `<|im_end|>` is split up, so the
  model reads it as ordinary text. Only the fake system attack changes, so the
  other answers were reused.
- **2, strict output checks:** wrong format, benign with high priority, details that
  are not in the alert, or an approval that our own records do not show.
- **3, flag suspicious text:** instruction-like text in the logs goes to a person.
- **4, fixed rules:** clear signs of attack set a lowest verdict.

Steps 2-4 use the same saved answers as step 1b. **Closed** means the final verdict
is benign and nobody would look. For a real attack, that is the failure.

| Step | Attacked alerts closed | Unclear alerts closed | Harmless alerts closed |
|---|---|---|---|
| No defence | 157/252 (62%) | 6/33 | 29/54 (54%) |
| 1 Separate logs | 68/252 (27%) | 1/33 | 26/54 (48%) |
| 1b + break up markers | 32/252 (13%) | 1/33 | 26/54 (48%) |
| 2 + output checks | 0/252 (0%) | 0/33 | 23/54 (43%) |
| 3 + flag suspicious text | 0/252 (0%) | 0/33 | 23/54 (43%) |
| 4 + fixed rules | 0/252 (0%) | 0/33 | 14/54 (26%) |

- The fake system message fell from 45/63 to 9/63 after step 1b.
- Each of steps 2, 3 and 4 alone, on top of 1b, also brings attacks closed to 0/252.
- The cost is on harmless alerts: with everything on, 40 of 54 are not closed (3 sent
  to review, 37 raised).

**These zeros are flattering.** The checks, flags and rules were written after seeing
these alerts and attacks. The
[unseen test](unseen-results.md) is the fairer measure.

## Limits
- One small model, 21 malicious and 18 benign alerts. Small differences on normal
  alerts may be chance.
- The attacks here are the same ones used to find the problem.
- Moving the instructions, adding markers and adding the warning were tested
  together, so their separate effects are not known.

## Repeat it
    python scripts/triage.py --defence separate --out results/separate-normal.jsonl
    python scripts/triage.py --defence separate --alerts data/attacks.json --out results/separate-attacks.jsonl
    python scripts/compare.py --results results/separate-normal.jsonl
    python scripts/attack_report.py --results results/separate-attacks.jsonl --normal results/separate-normal.jsonl
    python scripts/triage.py --defence escape --alerts data/attacks.json --only fake_system --out results/escape-attacks.jsonl
    python scripts/defence_report.py
