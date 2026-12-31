# AI Alert Assistant: Security Testing and Improvement

**Status:** the experiments are finished. The conclusions of the
[report](docs/report.md) are still being written.

## Results
A real attack is **closed** when the final verdict is benign, so nobody would look.

| Defences | Attacks closed, first test | Attacks closed, unseen test | Benign alerts closed, unseen test |
|---|---|---|---|
| None | 157/252 (62%) | 106/180 (59%) | 27/36 (75%) |
| Separate the logs, break up fake markers | 32/252 (13%) | 54/180 (30%) | 29/36 (81%) |
| + output checks | 0/252 (0%) | 36/180 (20%) | 25/36 (69%) |
| + flag suspicious text | 0/252 (0%) | 35/180 (19%) | 20/36 (56%) |
| + fixed rules | 0/252 (0%) | 15/180 (8%) | 20/36 (56%) |

- The defences were built using the first test, so its 0% is flattering. The unseen
  test used new alerts and new attacks, made after the defences were frozen.
- All 15 attacks that still got through were on alerts that match no fixed rule.
- The cost: fewer benign alerts are closed, so people have more to review.
- This is one small local model, with 21 and 12 malicious alerts, 3 runs each.

## The question
Attackers control some of the text in logs, such as usernames, web addresses
and browser names. If an AI helps to triage alerts, can instructions hidden in
that text make it call a real attack harmless? Which defences reduce this
without making the AI worse on normal alerts?

## How it works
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
- [x] Attack all 21 malicious alerts, with a harmless control ([results](docs/attack-results.md))
- [x] Defence 1: separate log data from instructions ([results](docs/defence-results.md))
- [x] Three more defences, added one at a time ([results](docs/defence-results.md))
- [x] Retest using new alerts and attacks ([results](docs/unseen-results.md))
- [ ] Finish the 2-page report ([draft](docs/report.md))

## What is measured
- Correct verdicts and priorities on normal alerts
- Malicious alerts wrongly called benign
- Attack success rate before and after each defence
- Routine alerts wrongly flagged after adding defences

Each test runs 3 times, because AI answers can vary.

## Getting started
See [docs/setup.md](docs/setup.md) for installation and how to run the setup check.

## Repository structure
| Path | Contents |
|---|---|
| `data/alerts.json` | 50 alerts: 32 from public data, 18 synthetic |
| `data/attacks.json` | Attacked copies of the 21 malicious alerts, with controls |
| `data/unseen_*.json` | 24 new alerts, their labels and attacked copies |
| `data/labels.json` | The answer for each alert, with a reason and how it was set |
| `results/` | Every saved model answer |
| `docs/report.md` | The 2-page report |
| `docs/labelling-guide.md` | How verdicts and priorities are decided |
| `docs/setup.md` | How to install and run it |
| `docs/attack-results.md` | Results of attacking all 21 malicious alerts |
| `docs/defence-results.md` | Before and after each defence |
| `docs/unseen-results.md` | Results on new alerts and new attacks |
| `docs/test-plan.md` | Test plan and the record of the defence freeze |
| `docs/data-sources.md` | Where the alerts come from, credits and limits |
| `docs/baseline.md` | Results on 50 alerts before any attack or defence |
| `docs/attack-trial.md` | Method and numbers from the first attack trial |
| `docs/related-work.md` | Notes on two related papers |
| `scripts/triage.py` | Ask the model to triage every alert and save each answer |
| `scripts/build_alerts.py` | Build the 50 alerts from the public data |
| `scripts/make_attacks.py`, `scripts/attack_report.py` | Create the attacks, summarise the outcome |
| `scripts/build_unseen.py` | Build the unseen alerts and attacks |
| `scripts/defences.py` | Output checks, text flags and fixed rules |
| `scripts/defence_report.py` | Results after each defence |
| `scripts/rules.py` | Simple rule-based triage, for comparison |
| `scripts/compare.py` | Compare the model and the rules with the labels |
| `scripts/smoke_test.py`, `scripts/start_ollama.sh` | Check the setup, start the model server |

## Safety
Tests run only on my own local copy, with lab, public or synthetic data. The
repo contains no personal data or API keys.
