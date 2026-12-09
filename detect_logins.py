import json
from datetime import datetime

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