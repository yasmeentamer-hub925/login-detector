import json
from datetime import datetime, timedelta

REQUIRED_FIELDS = ["event_id", "timestamp", "username", "source_ip", "result", "host"]

events = []
rejected = []

with open("data/auth_events.jsonl", "r") as f:
    for line_number, line in enumerate(f, start=1):
        # Check 1: can I read this line?
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            rejected.append({"line": line_number, "reason": "invalid JSON"})
            continue

        # Check 2: is anything missing?
        missing = []
        for field in REQUIRED_FIELDS:
            if field not in event:
                missing.append(field)
        if missing:
            rejected.append({"line": line_number, "reason": "missing fields: " + ", ".join(missing)})
            continue

        # Check 3: is the result valid?
        if event["result"] not in ["success", "failure"]:
            rejected.append({"line": line_number, "reason": "invalid result"})
            continue

        # Check 4: is the timestamp a real time?
        try:
            event["time"] = datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            rejected.append({"line": line_number, "reason": "invalid timestamp"})
            continue

        events.append(event)


# Put the good events in time order
def get_time(e):
    return e["time"]

events.sort(key=get_time)

print("Accepted:", len(events))
print("Rejected:", len(rejected))
for r in rejected:
    print("  Line", r["line"], "-", r["reason"])


# Group failures by (username, source_ip)
failures = {}
for e in events:
    if e["result"] == "failure":
        key = (e["username"], e["source_ip"])
        if key not in failures:
            failures[key] = []
        failures[key].append(e)

print("Folders:", len(failures))


# Rule 1: repeated failures (brute force)
THRESHOLD = 5
WINDOW = timedelta(minutes=10)

findings = []
for key, group in failures.items():
    for i in range(len(group)):
        start_time = group[i]["time"]
        in_window = []
        for e in group[i:]:
            if e["time"] - start_time <= WINDOW:
                in_window.append(e)
        if len(in_window) >= THRESHOLD:
            findings.append({
                "rule": "repeated_failures",
                "username": key[0],
                "source_ip": key[1],
                "failure_count": len(in_window),
                "evidence_event_ids": [e["event_id"] for e in in_window],
            })
            break

print("Brute-force findings:", len(findings))
for f in findings:
    print(" ", f["username"], "from", f["source_ip"], "-", f["failure_count"], "failures")