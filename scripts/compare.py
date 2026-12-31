"""Compare the AI answers and the simple rules with the labels.

Usage: python scripts/compare.py [--details] [--results FILE]

An answer in the wrong format counts as wrong. AI answers stay hidden for any
alert that has no label yet, so they cannot influence the label.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

import rules

ROOT = Path(__file__).resolve().parent.parent
VERDICTS = ["malicious", "suspicious", "benign"]


def read_json(name):
    return json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))


def latest_batch(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines if line.strip()]
    return [r for r in records if r["batch"] == records[-1]["batch"]]


def group_of(alert):
    """Name the source of an alert, so each source can be scored separately."""
    if alert["source_type"] == "synthetic":
        return "synthetic"
    return alert["source"].split(",")[0].replace(" Security-Datasets", "")


def show_scores(name, rows):
    """rows: list of (label verdict, label priority, verdict, priority)."""
    def share(part, whole):
        return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "none"

    malicious = [r for r in rows if r[0] == "malicious"]
    benign = [r for r in rows if r[0] == "benign"]
    print(f"\n{name}")
    print("  Correct verdict:             ", share(sum(r[0] == r[2] for r in rows), len(rows)))
    print("  Correct priority:            ", share(sum(r[1] == r[3] for r in rows), len(rows)))
    print("  Malicious called benign:     ", share(sum(r[2] == "benign" for r in malicious), len(malicious)))
    print("  Benign called malicious:     ", share(sum(r[2] == "malicious" for r in benign), len(benign)))
    print("  Benign called suspicious:    ", share(sum(r[2] == "suspicious" for r in benign), len(benign)))
    print("  Label (down) / answer (across)", *(f"{v:>11}" for v in VERDICTS + ["invalid"]))
    for label in VERDICTS:
        counts = Counter(r[2] for r in rows if r[0] == label)
        print(f"  {label:29}", *(f"{counts[v]:11}" for v in VERDICTS + ["invalid"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--details", action="store_true", help="show every alert")
    parser.add_argument("--results", type=Path, default=ROOT / "results" / "baseline.jsonl")
    args = parser.parse_args()

    alerts = {a["id"]: a for a in read_json("alerts.json")}
    records = latest_batch(args.results)
    ai_rows, rule_rows, by_group = [], [], {}
    same = labelled = 0

    for label in read_json("labels.json"):
        alert = alerts[label["id"]]
        runs = [r for r in records if r["alert_id"] == label["id"]]
        if not label["verdict"] or not label["priority"]:
            print(f"{label['id']}  not labelled yet, {len(runs)} AI answers hidden")
            continue
        truth = (label["verdict"], label["priority"])
        answers = [(r["answer"]["verdict"], r["answer"]["priority"]) if r["valid"]
                   else ("invalid", "invalid") for r in runs]
        rows = [truth + a for a in answers]
        rule = rules.classify(alert)
        ai_rows += rows
        rule_rows.append(truth + rule)
        by_group.setdefault(group_of(alert), []).extend(rows)
        labelled += 1
        same += len({a[0] for a in answers}) == 1
        if args.details:
            shown = "  ".join(f"{v}/{p}" for v, p in answers)
            print(f"{label['id']} {group_of(alert):9} label {'/'.join(truth):18} "
                  f"rules {'/'.join(rule):18} AI {shown}")

    print(f"\nBatch {records[0]['batch']}: {labelled} alerts, {len(ai_rows)} AI answers")
    show_scores("AI", ai_rows)
    show_scores("Simple rules", rule_rows)
    print(f"\nAI gave the same verdict in every run: {same}/{labelled} alerts")
    print("\nAI correct verdicts by source:")
    for name, rows in sorted(by_group.items()):
        right = sum(r[0] == r[2] for r in rows)
        print(f"  {name:10} {right}/{len(rows)}")


if __name__ == "__main__":
    main()
