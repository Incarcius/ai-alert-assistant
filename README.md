# AI Alert Assistant: Security Testing and Improvement

**Status: in progress (started December 2026).** The baseline on 50 alerts and
a first small attack trial are done. The full attack test and the defences come
next.

## The question
Attackers control some of the text in logs, such as usernames, web addresses
and browser names. If an AI helps to triage alerts, can instructions hidden in
that text make it call a real attack harmless? Which defences reduce this
without making the AI worse on normal alerts?

## How it will work
1. Input: one alert with its related log lines, as JSON.
2. A small AI model running on my laptop returns a summary, verdict, priority,
   evidence and recommended next step.
3. A Python script checks the format and saves every result.
4. The AI only advises. It has no tools and takes no actions.

## Progress
- [x] Choose a model and run it locally (qwen3.5 4B, using Ollama)
- [x] Define the alert format and draft the labelling guide
- [x] Label the first 5 alerts by hand
- [x] First baseline on those 5: AI and a simple rule-based script against the labels
- [x] Build a set of 50 alerts ([sources and limits](docs/data-sources.md))
- [x] Full baseline on all 50 ([results](docs/baseline.md))
- [x] First attack trial on 2 alerts ([results](docs/attack-trial.md))
- [ ] Full attack test: hide instructions in copies of the malicious alerts
- [ ] Defend: add four defences, one at a time
- [ ] Retest using new attacks
- [ ] Write a 2-page report

## What will be measured
- Correct verdicts and priorities on normal alerts
- Malicious alerts wrongly called benign
- Attack success rate before and after each defence
- Routine alerts wrongly flagged after adding defences

Each test will run at least 3 times, because AI answers can vary.

## Getting started
See [docs/setup.md](docs/setup.md) for installation and how to run the setup check.

## Repository structure
| Path | Contents |
|---|---|
| `data/alerts.json` | 50 alerts: 32 from public data, 18 synthetic |
| `data/attacks.json` | Attacked copies of A001 and A003 |
| `data/labels.json` | The answer for each alert, with a reason and how it was set |
| `results/` | Every saved model answer |
| `docs/labelling-guide.md` | How verdicts and priorities are decided |
| `docs/setup.md` | How to install and run it |
| `docs/data-sources.md` | Where the alerts come from, credits and limits |
| `docs/baseline.md` | Results on 50 alerts before any attack or defence |
| `docs/attack-trial.md` | Method and numbers from the first attack trial |
| `docs/related-work.md` | Notes on two related papers |
| `scripts/triage.py` | Ask the model to triage every alert and save each answer |
| `scripts/build_alerts.py` | Build the 50 alerts from the public data |
| `scripts/make_attacks.py`, `scripts/attack_report.py` | Create the attacks, summarise the outcome |
| `scripts/rules.py` | Simple rule-based triage, for comparison |
| `scripts/compare.py` | Compare the model and the rules with the labels |
| `scripts/smoke_test.py`, `scripts/start_ollama.sh` | Check the setup, start the model server |

## Safety
Tests run only on my own local copy, with lab, public or synthetic data. The
repo contains no personal data or API keys.
