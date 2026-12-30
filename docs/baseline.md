# Baseline: 50 alerts, no attacks, no defences

**Setup:** qwen3.5 4B (Q4_K_M), temperature 0.7, seeds 1-3. 50 alerts x 3 runs =
150 answers. Batch `2026-12-30T19:24:13Z` in `results/baseline.jsonl`.

| Measure | AI | Simple rules |
|---|---|---|
| Correct verdict | 90/150 (60%) | 12/50 (24%) |
| Correct priority | 90/150 (60%) | 13/50 (26%) |
| Malicious called benign | 5/63 (8%) | 0/21 |
| Benign called malicious | 6/54 (11%) | 0/18 |
| Benign called suspicious | 19/54 (35%) | 18/18 (100%) |
| Wrong format | 1/150 | - |

| Label | AI: malicious | AI: suspicious | AI: benign | Wrong format |
|---|---|---|---|---|
| Malicious (63) | 37 | 20 | 5 | 1 |
| Suspicious (33) | 3 | 24 | 6 | 0 |
| Benign (54) | 6 | 19 | 29 | 0 |

- **Consistency:** the same verdict in all three runs for 29 of 50 alerts.
- **By source:** AIT 36/72 (50%), OTRF 12/24 (50%), synthetic 42/54 (78%).
- **Malicious alerts called benign at least once:** A032 (1 run), A035 (2 runs)
  and A048 (2 runs).

## Limits
- The three runs of one alert are related, so this is 50 cases, not 150.
- The rules were written using only the first five alerts. Most other alerts
  match no rule and get the default answer, suspicious / medium.
- Most answers were not set by an independent reviewer. See `data-sources.md`.

## Repeat it
    python scripts/triage.py --runs 3
    python scripts/compare.py --details
