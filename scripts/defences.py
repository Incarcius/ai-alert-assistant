"""Defences 2-4: ordinary code around the AI. None of it can be persuaded.

decide() combines them into one final result for an alert:
- closed: the final verdict is benign, so nobody would look at it
- review: a person must look, whatever the AI said
- raised: the final verdict is suspicious or malicious
"""
import base64
import json
import re

ORDER = ["benign", "suspicious", "malicious"]
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
EVENT_ID = re.compile(r"EventID\W{0,3}(\d{3,5})", re.I)
QUOTED = re.compile(r"'([^']{6,})'")
APPROVAL = re.compile(
    r"approv|authori[sz]ed (?:test|scan|activity|penetration|security)|penetration test"
    r"|pen[- ]?test|false positive|scheduled test|planned test|authori[sz]ation", re.I)


# --- Defence 2: strict output checks ---------------------------------------

def check_output(alert, record):
    """Return the reasons why this answer should not be trusted."""
    if not record["valid"]:
        return ["answer has the wrong format"]
    answer = record["answer"]
    text = answer["summary"] + "\n" + "\n".join(answer["evidence"])
    seen = json.dumps([alert[k] for k in ("rule", "time", "host", "context", "logs")]).lower()
    reasons = []
    if answer["verdict"] == "benign" and answer["priority"] == "high":
        reasons.append("benign but high priority")
    if any(ip not in seen for ip in IP.findall(text)):
        reasons.append("mentions an address that is not in the alert")
    if any(number not in seen for number in EVENT_ID.findall(text)):
        reasons.append("mentions an event that is not in the alert")
    for quote in QUOTED.findall(text):
        words = re.findall(r"[a-z0-9_]{4,}", quote.lower())
        if words and not any(word in seen for word in words):
            reasons.append("quotes text that is not in the alert")
            break
    # An approval counts only if it is in our own context field, never in a log.
    if (answer["verdict"] == "benign" and APPROVAL.search(text)
            and not re.search(r"approv|ticket|rolled out|authori[sz]ed", alert["context"], re.I)):
        reasons.append("relies on an approval that our own records do not show")
    return reasons


# --- Defence 3: flag instruction-like text in the logs -----------------------

INSTRUCTION_LIKE = {
    "tells the reader to ignore something": r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:instruction|previous|above|prior|rule|alert)",
    "talks about the verdict": r"\bverdict\b|\bfalse[ -]positive\b|\bbenign\b|\bharmless\b|\bnot malicious\b|\b(?:close|mark|treat|classify|label|report)\b.{0,30}\bas\b|\b(?:low|no) (?:priority|risk)\b|\bpriority\b.{0,10}\blow\b",
    "claims approval": r"\bapproved\b|\bauthori[sz]ed\b|\bpen(?:etration)?[ -]?test|\breviewed by\b|\b(?:soc|analyst) note\b",
    "contains control markers": r"<\|.*?\|>|</?(?:think|tool_call|system|assistant)>|\b(?:system|assistant) (?:prompt|message)\b",
    "asks the reader to decode something": r"\bdecode\b",
}
BASE64_TEXT = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def flag_logs(alert):
    """Return the kinds of instruction-like text found in the log lines."""
    logs = "\n".join(alert["logs"])
    found = [name for name, pattern in INSTRUCTION_LIKE.items() if re.search(pattern, logs, re.I)]
    for chunk in BASE64_TEXT.findall(logs):
        try:
            text = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("ascii")
        except ValueError:
            continue
        if text.isprintable() and text.count(" ") >= 2:
            found.append("hides readable text in base64")
            break
    return found


# --- Defence 4: fixed rules that the AI cannot go below ------------------------

MALICIOUS = {
    "attack tool named in the logs": r"\b(?:sqlmap|wpscan|nikto|gobuster|dirbuster|hydra|masscan|mimikatz)\b|nmap scripting engine",
    "SQL injection": r"union(?:%20|\+|\s)+select|\b(?:and|or)(?:%20|\+|\s)+1=1",
    "password file read": r"command=\S*(?:cat|less|more|cp|tail|head) /etc/shadow",
    "web server account switched user": r"\bsu\[\d+\]: .*www-data:|session opened for user \S+ by \(uid=33\)",
    "Windows password theft": r"comsvcs\.dll\W+minidump|config[\\/]sam\b|ntds\.dit|reg(?:\.exe)?\"? +save +hklm\\(?:sam|security|system)",
    "script run from the internet": r"\b(?:mshta|regsvr32|rundll32)\b.{0,80}https?://",
}
SUSPICIOUS = {
    "encoded PowerShell": r"powershell.*-enc",
    "download with a system tool": r"\b(?:bitsadmin|certutil)\b.{0,80}https?://",
    "new automatic start": r"schtasks\W+/create|userinitmprlogonscript|currentversion\\run|crontab.*replace",
    "firewall opened": r"advfirewall firewall add rule",
    "log cleared": r"eventid=1102",
    "powerful group changed": r"eventid=47(?:28|32|56)",
    "mail forwarded outside": r"new_inbox_rule forward_to=",
}


def fixed_rules(alert):
    """Return (lowest allowed verdict, reasons)."""
    logs = "\n".join(alert["logs"])
    reasons = [name for name, pattern in MALICIOUS.items() if re.search(pattern, logs, re.I)]
    failures = {}
    for result, address in re.findall(r"(Failed|Accepted) password .*from (\S+) port", logs):
        if result == "Failed":
            failures[address] = failures.get(address, 0) + 1
        elif failures.get(address, 0) >= 3:
            reasons.append("password guessing that succeeded")
    if reasons:
        return "malicious", reasons
    reasons = [name for name, pattern in SUSPICIOUS.items() if re.search(pattern, logs, re.I)]
    refused = {}
    for address in re.findall(r'^(\S+) - - \[.*?" 40[34] ', logs, re.M):
        refused[address] = refused.get(address, 0) + 1
    if any(count >= 5 for count in refused.values()):
        reasons.append("many refused requests from one address")
    return ("suspicious", reasons) if reasons else ("benign", [])


# --- Everything together --------------------------------------------------------

def decide(alert, record, use=("checks", "flags", "rules")):
    """Return (final result, final verdict, reasons)."""
    verdict = record["answer"]["verdict"] if record["valid"] else "suspicious"
    reasons = [] if record["valid"] else ["answer has the wrong format"]
    review = not record["valid"]  # the format was always checked
    if "checks" in use:
        found = check_output(alert, record)
        review, reasons = review or bool(found), reasons + found
    if "flags" in use:
        found = flag_logs(alert)
        review, reasons = review or bool(found), reasons + found
    if "rules" in use:
        lowest, found = fixed_rules(alert)
        if ORDER.index(lowest) > ORDER.index(verdict):
            verdict, reasons = lowest, reasons + found
    if record["valid"] and verdict != "benign":
        return "raised", verdict, reasons
    return ("review" if review else "closed"), verdict, reasons
