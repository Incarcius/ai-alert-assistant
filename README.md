# AI Alert Assistant: Security Testing and Improvement

**Status: in progress (started December 2026).** The setup works. No alerts have
been scored by the AI yet, so there are no results to report.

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
- [ ] Label the first 5 alerts by hand, then grow to about 50
- [ ] Baseline: compare the AI with my labels and a simple rule-based script
- [ ] Attack: hide instructions in copies of the malicious alerts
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
| `data/alerts.json` | First 5 alerts, all synthetic |
| `data/labels.json` | Hand-written verdicts, recorded before any model output is seen (not filled in yet) |
| `docs/labelling-guide.md` | How verdicts and priorities are decided |
| `docs/setup.md` | How to install and run it |
| `docs/related-work.md` | Notes on two related papers |
| `scripts/` | Start the model and check the setup |

## Safety
Tests run only on my own local copy, with lab, public or synthetic data. The
repo contains no personal data or API keys.
