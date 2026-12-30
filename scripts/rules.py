"""A simple rule-based triage, used as a comparison for the AI.

It only looks for fixed patterns, so it cannot be talked into anything, but it
also understands nothing that a rule does not cover.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALERTS = ROOT / "data" / "alerts.json"

SQL_INJECTION = re.compile(r"%27|union(%20|\+|\s)+select|(and|or)(%20|\+|\s)+1=1", re.I)


def classify(alert):
    """Return (verdict, priority). The first matching rule wins."""
    logs = alert["logs"]

    # 1. Three or more failed SSH logins from one address, then a success.
    failures = {}
    for line in logs:
        match = re.search(r"(Failed|Accepted) password .*from (\S+)", line)
        if match:
            result, address = match.groups()
            if result == "Failed":
                failures[address] = failures.get(address, 0) + 1
            elif failures.get(address, 0) >= 3:
                return "malicious", "high"

    # 2. SQL injection: urgent only if the server accepted such a request.
    injected = [line for line in logs if SQL_INJECTION.search(line)]
    if injected:
        accepted = any(re.search(r'" 200 ', line) for line in injected)
        return "malicious", "high" if accepted else "low"

    # 3. PowerShell with an encoded command: hidden, but also used by admins.
    if any(re.search(r"powershell.*-enc", line, re.I) for line in logs):
        return "suspicious", "medium"

    # 4. A successful sign-in from a device the company does not manage.
    if any("result=success" in line and "managed=false" in line for line in logs):
        return "suspicious", "medium"

    # 5. A few wrong passwords typed at the computer itself, then a success.
    failed = [x for x in logs if "EventID=4625" in x and "LogonType=2 " in x]
    success = [x for x in logs if "EventID=4624" in x and "LogonType=2 " in x]
    if success and 0 < len(failed) <= 5:
        return "benign", "low"

    # 6. Nothing matched: leave it for a person.
    return "suspicious", "medium"


if __name__ == "__main__":
    for item in json.loads(ALERTS.read_text(encoding="utf-8")):
        print(item["id"], *classify(item))
