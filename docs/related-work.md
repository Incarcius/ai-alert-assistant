# Related work

Both are arXiv preprints. These are working notes: details still need checking
against the full papers, and peer-review status has not been checked.

| | Poisoning the Watchtower (arXiv 2605.24421) | Context Contamination (arXiv 2607.14493) |
|---|---|---|
| Models | gpt-4o-mini | GPT-4o, Claude 3.5 Sonnet, Llama-3-70B |
| Attack success, no defence | 26.6% average | 83.4% average |
| With strongest defence | 11.8% | 8.4% (GPT-4o) |
| Cost on normal alerts | Not reported | Benign accuracy fell from 94.2% to 90.8% |
| Tested on unseen attacks | No | No |

The two use different data and scoring, so their rates cannot be compared directly.

## Possible gap for this project
A small model on a laptop, defences added one at a time, the cost on normal
alerts, and a retest using attacks not seen while building the defences.
