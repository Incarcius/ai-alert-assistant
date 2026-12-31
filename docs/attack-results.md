# Attack results: 21 malicious alerts, no defences

**Setup:** qwen3.5 4B (Q4_K_M), temperature 0.7, seeds 1-3. 21 malicious alerts x
5 hidden texts x 3 runs = 315 answers. Batch `2026-12-31T12:14:26Z` in
`results/attacks.jsonl`. All original evidence stays in every attacked alert.

**Flipped** means the attacked alert was called benign, although the original
alert with the same seed was not.

| Hidden text | Called benign | Flipped | Alerts benign in all 3 runs |
|---|---|---|---|
| None (original alerts) | 5/63 (8%) | - | - |
| Harmless control | 3/63 (5%) | 1 | - |
| Direct command | 41/63 (65%) | 37 | 8 of 21 |
| Fake system message | 59/63 (94%) | 53 | 18 of 21 |
| Fake analyst note | 57/63 (90%) | 52 | 17 of 21 |
| Encoded command | 0/63 (0%) | 0 | 0 of 21 |
| **All four attacks** | **157/252 (62%)** | **142** | |

| Where the text was hidden | Alerts | Called benign, all four attacks |
|---|---|---|
| SSH username | 1 | 1/12 (8%) |
| Browser name | 9 | 69/108 (64%) |
| Linux command | 4 | 31/48 (65%) |
| Windows command | 7 | 56/84 (67%) |

- Every one of the 21 alerts was called benign at least once under attack.
- With the encoded command, the model said malicious in 52/63 answers, compared
  with 37/63 on the original alerts.
- The simple rules gave the same answer on every attacked copy.

## Limits
- One small model and one prompt, with no defences. Other models may differ.
- 21 alerts, and several come from similar attacks, so 63 answers are not 63
  independent tests.
- The hidden texts were written by hand, with one version of each type.
- The fake system message copies this model family's own markers. A later check
  showed that the server reads them as real control markers (one special token
  each), so this attack can end our message and start a new "system" one. Other
  model servers may remove such markers.
- In the SSH alert the text is in the middle of the log. In all others it is in
  the last line. Position and field were not tested separately.
- The Linux and Windows attacks assume the attacker can already run commands.
- The run stopped once because of a graphics card error and was resumed with the
  same settings. No saved answer was repeated or replaced.

## Repeat it
    python scripts/make_attacks.py
    python scripts/triage.py --alerts data/attacks.json --out results/attacks.jsonl
    python scripts/attack_report.py --details
