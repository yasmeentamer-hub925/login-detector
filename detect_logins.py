from datetime import datetime
import json

REQUIRED_FIELDS = ["event_id", "timestamp", "username", "source_ip", "result", "host"]

events = []
rejected = []

with open("data/messy_sample.jsonl", "r") as f:
    for line_number, line in enumerate(f, start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            rejected.append({"line": line_number, "reason": "invalid JSON"})
            continue

        missing = []
        for field in REQUIRED_FIELDS:
            if field not in event:
                missing.append(field)
        if missing:
            rejected.append({"line": line_number, "reason": "missing fields: " + ", ".join(missing)})
            continue

        if event["result"] not in ["success", "failure"]:
            rejected.append({"line": line_number, "reason": "___"})
            continue

        try:
            event["time"] = datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            rejected.append({"line": line_number, "reason": "invalid timestamp"})
            continue

        events.append(event)

print("Accepted:", len(events))
print("Rejected:", len(rejected))
for r in rejected:
    print("  Line", r["line"], "-", r["reason"])