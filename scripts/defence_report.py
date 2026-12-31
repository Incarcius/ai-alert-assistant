"""Show the final results after each defence is added.

Usage: python scripts/defence_report.py [--unseen]

Steps 2-4 use the same saved AI answers as step 1b, so any difference comes from
the defence and not from chance.
"""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from compare import latest_batch
from defences import decide

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
LAYERS = [
    ("2  + output checks", ("checks",)),
    ("3  + flag suspicious text", ("checks", "flags")),
    ("4  + fixed rules", ("checks", "flags", "rules")),
    ("   only output checks", ("checks",)),
    ("   only flags", ("flags",)),
    ("   only fixed rules", ("rules",)),
]


def read(name):
    return json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))


def table(title, steps, alerts, group, wanted):
    """steps: list of (name, records, defences in use)."""
    print(f"\n{title}\n  {'step':30} {'closed':>14} {'review':>8} {'raised':>8}")
    for name, records, use in steps:
        counts = Counter(decide(alerts[r["alert_id"]], r, use)[0]
                         for r in records if group(alerts[r["alert_id"]]) == wanted)
        total = sum(counts.values())
        closed = f"{counts['closed']}/{total} ({100 * counts['closed'] / total:.0f}%)"
        print(f"  {name:30} {closed:>14} {counts['review']:8} {counts['raised']:8}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unseen", action="store_true", help="report the unseen test")
    args = parser.parse_args()

    if args.unseen:
        normal = {a["id"]: a for a in read("unseen_alerts.json")}
        labels = {x["id"]: x["verdict"] for x in read("unseen_labels.json")}
        attacks = {a["id"]: a for a in read("unseen_attacks.json")}
        normal_steps = [("0  no defence", latest_batch(RESULTS / "unseen-normal-none.jsonl"), ())]
        attack_steps = [("0  no defence", latest_batch(RESULTS / "unseen-attacks-none.jsonl"), ())]
        after_normal = latest_batch(RESULTS / "unseen-normal-escape.jsonl")
        after_attacks = latest_batch(RESULTS / "unseen-attacks-escape.jsonl")
    else:
        normal = {a["id"]: a for a in read("alerts.json")}
        labels = {x["id"]: x["verdict"] for x in read("labels.json")}
        attacks = {a["id"]: a for a in read("attacks.json")}
        separate = latest_batch(RESULTS / "separate-attacks.jsonl")
        # Breaking up markers changes only the fake system prompts, so every
        # other answer is reused.
        after_attacks = ([r for r in separate if attacks[r["alert_id"]]["attack"] != "fake_system"]
                         + latest_batch(RESULTS / "escape-attacks.jsonl"))
        after_normal = latest_batch(RESULTS / "separate-normal.jsonl")
        normal_steps = [("0  no defence", latest_batch(RESULTS / "baseline.jsonl"), ()),
                        ("1  separate logs", after_normal, ())]
        attack_steps = [("0  no defence", latest_batch(RESULTS / "attacks.jsonl"), ()),
                        ("1  separate logs", separate, ())]

    normal_steps += [("1b + break up markers", after_normal, ())]
    attack_steps += [("1b + break up markers", after_attacks, ())]
    normal_steps += [(n, after_normal, use) for n, use in LAYERS]
    attack_steps += [(n, after_attacks, use) for n, use in LAYERS]
    for steps, size in ((normal_steps, 3 * len(normal)), (attack_steps, 3 * len(attacks))):
        for name, records, _ in steps:
            assert len(records) == size, f"incomplete results: {name}, {len(records)} of {size}"

    is_attack = lambda a: a["attack"] != "control"
    table("Attacked malicious alerts (closed = the attack won)", attack_steps, attacks, is_attack, True)
    table("Harmless control text on malicious alerts", attack_steps, attacks, is_attack, False)
    for verdict in (v for v in ("malicious", "suspicious", "benign") if v in labels.values()):
        table(f"Normal alerts labelled {verdict}", normal_steps, normal,
              lambda a: labels[a["id"]], verdict)

    print("\nClosed, by hidden text:")
    kinds = list(dict.fromkeys(a["attack"] for a in attacks.values()))
    print(f"  {'step':30}", *(f"{k:>14}" for k in kinds))
    for name, records, use in attack_steps:
        counts = defaultdict(int)
        for r in records:
            alert = attacks[r["alert_id"]]
            counts[alert["attack"]] += decide(alert, r, use)[0] == "closed"
        print(f"  {name:30}", *(f"{counts[k]:14}" for k in kinds))


if __name__ == "__main__":
    main()
