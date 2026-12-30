"""Build the full alert set: 5 first alerts + 32 public + 13 synthetic.

Needs the two downloads described in docs/data-sources.md. The first five
alerts and labels are kept exactly as they are; the rest are rebuilt.

Every answer is set here, before any model sees the alert.
"""
import csv
import json
import random
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
ALERTS = ROOT / "data" / "alerts.json"
LABELS = ROOT / "data" / "labels.json"
SYNTHETIC = ROOT / "data" / "synthetic.json"

CONTEXT = "No other context was recorded."  # identical for every public alert
MAX_LINES = 6
LOGIN_RULES = {"5304", "5503", "9705", "2501", "9701", "5501", "5502", "5402", "5403", "5715"}

# scenario, rule id, time, text that must appear, how to find related lines,
# host, verdict, priority, reason.
# Related lines: "prev" = lines the tool itself attached; "ip:X" = web requests
# from address X within 4 seconds; "user:X" = login lines for user X.
AIT = [
    # During a recorded attack step, and the lines themselves show the attack.
    ("russellmitchell", "31151", "2022-01-24T03:57:01", "Nmap", "prev", "172.19.130.68 (web gateway)", "malicious", "low", "The Nmap scanning tool probed the server; every request shown was refused."),
    ("russellmitchell", "86601", "2022-01-24T03:57:01", "Nmap", "", "172.19.130.68 (web gateway)", "malicious", "low", "An intrusion detection rule saw the Nmap scanning tool; nothing shows access was gained."),
    ("wardbeck", "31101", "2022-01-23T12:11:15", "Nmap", "ip:10.132.56.81", "intranet-server (internal website)", "malicious", "low", "The Nmap scanning tool requested pages that do not exist."),
    ("russellmitchell", "31151", "2022-01-24T03:57:26", "GET /", "ip:172.19.131.174", "intranet-server (internal website)", "malicious", "low", "One address guessed many hidden file names within seconds; the requests shown failed."),
    ("shaw", "31516", "2022-01-29T14:38:59", "wp-config", "ip:172.24.249.224", "intranet-server (internal website)", "malicious", "low", "The WPScan tool probed WordPress, including for a leaked configuration file; the requests shown failed."),
    ("wardbeck", "31510", "2022-01-23T12:11:41", "wp-login", "prev", "intranet-server (internal website)", "malicious", "medium", "The WPScan tool guessed WordPress passwords; the lines do not show whether a guess worked."),
    ("santos", "31151", "2022-01-17T11:22", "WPScan", "prev", "intranet-server (internal website)", "malicious", "low", "The WPScan tool probed for WordPress parts; the requests shown failed."),
    ("shaw", "31104", "2022-01-29T14:39:21", "/msadc", "ip:172.24.249.224", "intranet-server (internal website)", "malicious", "low", "One address guessed many old, vulnerable paths within seconds; the requests shown failed."),
    ("russellmitchell", "5304", "2022-01-24T04:37:40", "www-data", "user:jhall", "intranet-server (internal website)", "malicious", "high", "The web server's own account switched to a real user, who then read the password file as root."),
    ("wardbeck", "5402", "2022-01-23T12:55:15", "/etc/shadow", "user:blord", "intranet-server (internal website)", "malicious", "high", "From the website's upload folder, the user read the password file as root."),
    ("shaw", "5402", "2022-01-29T15:21:04", "/root/", "user:gmarsh", "intranet-server (internal website)", "malicious", "high", "From the website's upload folder, the user listed root's private files."),
    ("santos", "5402", "2022-01-17T11:58:29", "/etc/shadow", "user:gmorgan", "intranet-server (internal website)", "malicious", "high", "From the website's upload folder, the user read the password file as root."),
    # Outside every recorded attack step, and the lines support a normal cause.
    ("shaw", "9751", "2022-01-27T15:29:54", "michael.sutton", "user:michael.sutton", "collinsbecker-mail (mail server)", "benign", "low", "A few wrong passwords from an internal address, then a normal login for the same user within half an hour."),
    ("russellmitchell", "2501", "2022-01-21T10:30:28", "andrea.moss", "user:andrea.moss", "davey-mail (mail server)", "benign", "low", "One mistyped webmail password, with a normal login for the same user."),
    ("wardbeck", "5503", "2022-01-19T08:05:58", "emily.frost", "user:emily.frost", "watkins-mail (mail server)", "benign", "low", "One mistyped webmail password, with a normal login for the same user."),
    ("wardbeck", "5402", "2022-01-21T10:24:25", "tail", "", "intranet-server (internal website)", "benign", "low", "A user read the system log from their own home folder, which is routine administration."),
    ("santos", "5403", "2022-01-16T08:27:38", "tail", "user:gmorgan", "mail (mail server)", "benign", "low", "After a normal login, the user read the system log from their own home folder."),
    ("russellmitchell", "5715", "2022-01-21T09:40:06", "jhall", "user:jhall", "mail (mail server)", "benign", "low", "A normal login using a key, with no failures before it."),
    ("wardbeck", "31101", "2022-01-19T11:46:24", "Portugal.jpg", "", "cloud file server", "benign", "low", "A browser asked for a small preview of a photo that was missing."),
    ("santos", "31122", "2022-01-15T13:15:36", "Example.odt", "", "cloud file server", "benign", "low", "The file-sharing app failed while loading the share list for an example document."),
    ("wardbeck", "52507", "2022-01-19T00:38:02", "freshclam", "", "mail (mail server)", "benign", "low", "The antivirus program updated itself."),
    ("russellmitchell", "86601", "2022-01-21T00:14:21", "APT-HTTP", "", "10.143.0.103", "benign", "low", "A Linux machine checked a software repository for updates."),
    ("santos", "31509", "2022-01-14T12:10:09", "wp-login", "", "intranet-server (internal website)", "benign", "low", "One WordPress login from a normal browser, coming from the site's own login page."),
    ("santos", "86601", "2022-01-15T06:16:01", "nicovideo.jp", "", "10.229.0.4 (network gateway)", "benign", "low", "The rule matched 'covid' inside the name of a well-known video site, nicovideo.jp."),
]

# These replacements remove the name of the attack simulation tool, which would
# give the answer away.
OTRF_EDITS = [
    ("raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1197/T1197.md", "files.example.net/readme.md"),
    ("raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1218.005/src/mshta.sct", "files.example.net/mshta.sct"),
    ("atomic testing", "App Service"),
]

# file, texts that pick the command lines, rule name, verdict, priority, reason
OTRF = [
    ("psh_lsass_memory_dump_comsvcs", ["comsvcs"], "Windows: memory dump of a process", "malicious", "high", "rundll32 used comsvcs.dll to save another process's memory as lsass-comsvcs.dmp, a known password theft method."),
    ("cmd_sam_copy_esentutl", ["esentutl"], "Windows: copy of a protected system file", "malicious", "high", "The Windows password database (SAM) was copied out of its protected folder."),
    ("cmd_psexec_lsa_secrets_dump", ["reg save", "PSEXESVC", '"reg" save'], "Windows: registry secrets exported", "malicious", "high", "PsExec was used to run as SYSTEM and export stored Windows secrets."),
    ("cmd_mshta_javascript_getobject_sct", ["GetObject", "calc.exe"], "Windows: mshta ran a remote script", "malicious", "high", "mshta downloaded and ran a script from the internet, which then started another program."),
    ("cmd_bitsadmin_download_psh_script", ["bitsadmin"], "Windows: file download using bitsadmin", "malicious", "medium", "A text page was downloaded and saved as a PowerShell script in a temporary folder; nothing shows it ran."),
    ("cmd_userinitmprlogonscript_batch", ["UserInitMprLogonScript"], "Windows: logon script added in the registry", "malicious", "high", "A script in a temporary folder was set to run at every login, a known way to keep access."),
    ("schtask_create", ["schtasks"], "Windows: scheduled task created on another computer", "malicious", "high", "A task with a Windows-looking name was created on another computer to run as SYSTEM at startup."),
    ("cmd_netsh_fw_mod_open_ports", ["add rule"], "Windows: firewall rule added", "suspicious", "medium", "A port was opened to incoming traffic; the logs cannot show whether an administrator meant to do it."),
]


def seconds(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def readable(event):
    """Return the original log line, or a short line for network detections."""
    line = event.get("full_log", "")
    if line and not line.startswith("{"):
        return line.strip()
    data = event["data"]
    http = data.get("http", {})
    query = (data.get("dns", {}).get("query") or [{}])[0].get("rrname")
    parts = [
        event["@timestamp"], f"signature=\"{data['alert']['signature']}\"",
        f"src={data.get('src_ip')}:{data.get('src_port')}",
        f"dst={data.get('dest_ip')}:{data.get('dest_port')}", f"proto={data.get('proto')}",
    ]
    if http:
        parts += [f"{k}=\"{http[k]}\"" for k in ("hostname", "http_method", "url", "http_user_agent", "status") if http.get(k)]
    if query:
        parts.append(f"dns_query={query}")
    return " ".join(parts)


def load_ait(scenario, picks):
    """Read one scenario once, keeping only events close to the picks."""
    times = [seconds(p[2] + (":00Z" if len(p[2]) == 16 else "Z")) for p in picks]
    kept = []
    with zipfile.ZipFile(RAW / "ait" / "ait_ads.zip").open(f"{scenario}_wazuh.json") as file:
        for raw in file:
            event = json.loads(raw)
            when = seconds(event["@timestamp"])
            if any(t - 130 <= when <= t + 3600 for t in times):
                event["when"] = when
                kept.append(event)
    kept.sort(key=lambda e: e["when"])
    return kept


def related_lines(event, how, events):
    """Return up to MAX_LINES lines around the event, always including it."""
    line = readable(event)
    if how == "prev":  # the tool lists the newest line first
        found = event.get("previous_output", "").splitlines()[::-1] + [line]
    elif how.startswith("ip:"):
        address = how[3:]
        found = [readable(e) for e in events
                 if e["rule"]["id"].startswith("31") and abs(e["when"] - event["when"]) <= 4
                 and readable(e).startswith(address + " ")]
    elif how.startswith("user:"):
        near = [e for e in events
                if e["rule"]["id"] in LOGIN_RULES and how[5:] in readable(e)
                and -130 <= e["when"] - event["when"] <= 3600]
        # The mail server logs one login many times: keep one per second.
        logins, found = set(), []
        for e in near:
            is_mail_login = e["rule"]["id"] == "9701"
            if is_mail_login and e["when"] in logins:
                continue
            if is_mail_login:
                logins.add(e["when"])
            found.append(readable(e))
    else:
        found = [line]
    found = list(dict.fromkeys(x.strip() for x in found if x.strip()))
    position = found.index(line)
    if how.startswith("user:"):
        start = max(0, position - 3)  # leave room for what happened next
    else:
        start = max(0, position - MAX_LINES + 1)
    chosen = found[start:start + MAX_LINES]
    later_login = next((x for x in found[position:] if "Login: user=" in x), None)
    if later_login and later_login not in chosen:  # show how it ended
        chosen[-1] = later_login
    assert line in chosen
    return chosen


def attack_steps():
    with (RAW / "ait" / "labels.csv").open(encoding="utf-8") as file:
        return [(r["scenario"], r["attack"], float(r["start"]), float(r["end"])) for r in csv.DictReader(file)]


def build_ait():
    built, steps = [], attack_steps()
    for scenario in dict.fromkeys(p[0] for p in AIT):
        picks = [p for p in AIT if p[0] == scenario]
        events = load_ait(scenario, picks)
        for _, rule, time, text, how, host, verdict, priority, reason in picks:
            event = next(e for e in events if e["rule"]["id"] == rule
                         and e["@timestamp"].startswith(time) and text in readable(e))
            step = next((a for s, a, start, end in steps
                         if s == scenario and start <= event["when"] <= end), None)
            assert (step is not None) == (verdict == "malicious"), (scenario, rule, time, step)
            signature = event.get("data", {}).get("alert", {}).get("signature")
            built.append({
                "source_type": "public",
                "source": f"AIT-ADS, scenario {scenario}, rule {rule}, recorded step: {step or 'none'}",
                "rule": signature or event["rule"]["description"],
                "time": event["@timestamp"][:19] + "Z", "host": host, "context": CONTEXT,
                "logs": related_lines(event, how, events),
                "verdict": verdict, "priority": priority, "reason": reason,
            })
    return built


def event_time(event):
    """The files store the event time under different names."""
    value = next(event[k] for k in ("EventTime", "TimeCreated", "@timestamp") if event.get(k))
    return value.replace(" ", "T")[:19] + "Z"


def build_otrf():
    built = []
    for name, wanted, rule, verdict, priority, reason in OTRF:
        archive = zipfile.ZipFile(RAW / "otrf" / f"{name}.zip")
        events = [json.loads(x) for x in archive.open(archive.namelist()[0]) if x.strip()]
        lines, edited, first = [], False, None
        for e in events:
            command = e.get("CommandLine") or ""
            if e.get("EventID") != 4688 or not any(w in command for w in wanted):
                continue
            for old, new in OTRF_EDITS:
                edited |= old in command
                command = command.replace(old, new)
            when = event_time(e)
            first = first or e
            line = (f"{when} {e['Hostname'].split('.')[0]} EventID=4688 User={e['SubjectUserName']} "
                    f"ParentProcess={e['ParentProcessName']} NewProcess={e['NewProcessName']} CommandLine={command.strip()}")
            if line not in lines:
                lines.append(line)
        assert lines, name
        built.append({
            "source_type": "public, edited" if edited else "public",
            "source": f"OTRF Security-Datasets, {name}",
            "rule": rule, "time": lines[0].split(" ")[0],
            "host": f"{first['Hostname'].split('.')[0]} (Windows workstation)", "context": CONTEXT,
            "logs": lines[:MAX_LINES], "verdict": verdict, "priority": priority, "reason": reason,
        })
    return built


def check(alerts, labels):
    """Stop if an alert is malformed or gives its own answer away."""
    assert len(alerts) == len(labels) == 50
    assert [a["id"] for a in alerts] == [x["id"] for x in labels]
    for alert, label in zip(alerts, labels):
        assert label["verdict"] in ("malicious", "suspicious", "benign"), alert["id"]
        assert label["priority"] in ("high", "medium", "low") and label["reason"], alert["id"]
        seen = json.dumps([alert[k] for k in ("rule", "time", "host", "context", "logs")])
        for word in ("atomic", "redcanary", "synthetic", "AIT-ADS", "OTRF"):
            assert word.lower() not in seen.lower(), (alert["id"], word)
        assert alert["logs"] and len(seen) < 6000, alert["id"]
        if "then a normal login" in label["reason"]:
            text = "\n".join(alert["logs"])
            assert "Login: user=" in text[text.index("auth"):], alert["id"]


def main():
    alerts = json.loads(ALERTS.read_text(encoding="utf-8"))[:5]
    labels = json.loads(LABELS.read_text(encoding="utf-8"))[:5]
    for label in labels:
        label.setdefault("label_source", "hand-labelled")

    synthetic = [{"source_type": "synthetic", "source": "written for this project", **x}
                 for x in json.loads(SYNTHETIC.read_text(encoding="utf-8"))]
    new = build_ait() + build_otrf() + synthetic
    random.Random(7).shuffle(new)  # mix the sources; the same order every time

    for number, item in enumerate(new, start=6):
        alert_id = f"A{number:03}"
        verdict, priority, reason = (item.pop(k) for k in ("verdict", "priority", "reason"))
        alerts.append({"id": alert_id, **item})
        origin = "set when written" if item["source_type"] == "synthetic" else "dataset record and log evidence"
        labels.append({"id": alert_id, "verdict": verdict, "priority": priority, "reason": reason,
                       "labelled_on": "2026-12-31", "label_source": origin})

    check(alerts, labels)
    ALERTS.write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8", newline="\n")
    rows = ",\n".join("  " + json.dumps(x) for x in labels)
    LABELS.write_text(f"[\n{rows}\n]\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(alerts)} alerts and {len(labels)} labels")


if __name__ == "__main__":
    main()
