import json

events = []

with open("data/auth_events.jsonl", "r") as f:
    for line in f:
        event = json.loads(line)
        events.append(event)

print("Loaded", len(events), "events")
print("First event:", events[0])