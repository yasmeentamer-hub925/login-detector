import json


def load_events(path="data/auth_events.jsonl"):
    events = []
    with open(path, "r") as f:
        for line in f:
            events.append(json.loads(line))
    return events


EVENTS = load_events()


def get_user_events(username):
    """Return every login event for one username."""
    results = []
    for e in EVENTS:
        if e["username"] == username:
            results.append(e)
    return results


def get_ip_activity(source_ip):
    """Return every login event from one IP address."""
    results = []
    for e in EVENTS:
        if e["source_ip"] == source_ip:
            results.append(e)
    return results


# Quick test: only runs when you run this file directly
if __name__ == "__main__":
    admin_events = get_user_events("admin")
    print("admin events:", len(admin_events))
    for e in get_ip_activity("198.51.100.21"):
        print(e["timestamp"], e["username"], e["result"])