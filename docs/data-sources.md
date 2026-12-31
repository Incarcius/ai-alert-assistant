# Data sources

`data/alerts.json` holds 50 alerts:

| Source | Malicious | Suspicious | Benign | Total |
|---|---|---|---|---|
| First five (synthetic, hand-labelled) | 2 | 2 | 1 | 5 |
| AIT Alert Data Set | 12 | 0 | 12 | 24 |
| OTRF Security Datasets | 7 | 1 | 0 | 8 |
| Synthetic | 0 | 8 | 5 | 13 |
| **Total** | **21** | **11** | **18** | **50** |

## How the answers were set
All answers were set before the model saw the alert. Each has a written reason
and a `label_source` in `data/labels.json`.

- **AIT:** attack alerts fall inside a recorded attack step, and normal alerts
  fall outside every one. Each was also chosen because its log lines support the
  answer.
- **OTRF:** each file records one simulated attack. One alert is labelled
  suspicious because its log cannot show that the action was unwanted.
- **Synthetic:** the answer was decided when the alert was written.
- **Priority** is not in the public data. It follows `labelling-guide.md`.

## Limits
- Only five answers were hand-labelled in full. Five more (A010, A017, A019,
  A035, A040) were reviewed with the answer visible, and none were changed.
- AIT's recorded attack times are incomplete: at least one DNS alert outside
  them looks like data theft, so times alone were not trusted.
- Several AIT alerts come from similar attacks in different scenarios, so they
  are not fully independent.
- All OTRF alerts are Windows attacks. Synthetic Windows alerts with normal
  causes were added so that "Windows" does not simply mean "malicious".
- All unclear alerts except one are synthetic.

## Unseen test
`data/unseen_alerts.json` holds 24 more alerts, chosen or written after the defences
were frozen: 12 from four AIT scenarios not used above (fox, harrison, wheeler,
wilson) and 12 synthetic. Each half has 6 malicious and 6 benign alerts. Their
labels, in `data/unseen_labels.json`, were not independently reviewed.

## Changes to public data
- Up to six related lines were kept per alert.
- Network detections and Windows events were shortened to one readable line.
- In three OTRF alerts, the name or address of the attack simulation tool was
  replaced because it gave the answer away. These are marked `public, edited`.

## Rebuild
1. Download `ait_ads.zip` (96.2 MB) and `labels.csv` from
   https://zenodo.org/records/8263181 into `data/raw/ait/`.
2. Download the eight zip files named in `scripts/build_alerts.py` from
   https://github.com/OTRF/Security-Datasets into `data/raw/otrf/`.
3. Run `python scripts/build_alerts.py`.

## Credits
- **AIT Alert Data Set**, licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), changed as described
  above. Landauer, M., Skopik, F., Wurzenberger, M. (2024): Introducing a New
  Alert Data Set for Multi-Step Attack Analysis. Proceedings of the 17th Cyber
  Security Experimentation and Test Workshop.
- **OTRF Security Datasets**, MIT licence, copyright 2021 Open Threat Research
  Forge. Full text: `data/LICENSE-OTRF.txt`.
