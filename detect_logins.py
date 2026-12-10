import json
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

REQUIRED_FIELDS = ["event_id", "timestamp", "username", "source_ip", "result", "host"]
INPUT_FILE = "data/auth_events.jsonl"

events = []
rejected = []

with open(INPUT_FILE, "r") as f:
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


# Group failures by source_ip only
ip_failures = {}
for e in events:
    if e["result"] == "failure":
        ip = e["source_ip"]
        if ip not in ip_failures:
            ip_failures[ip] = []
        ip_failures[ip].append(e)


# Rule 2: password spraying (one IP, many different accounts)
SPRAY_THRESHOLD = 8

spray_findings = []
for ip, group in ip_failures.items():
    for i in range(len(group)):
        start_time = group[i]["time"]
        in_window = []
        for e in group[i:]:
            if e["time"] - start_time <= WINDOW:
                in_window.append(e)
        usernames = set(e["username"] for e in in_window)
        if len(usernames) >= SPRAY_THRESHOLD:
            spray_findings.append({
                "rule": "password_spraying",
                "source_ip": ip,
                "account_count": len(usernames),
                "accounts": sorted(usernames),
                "evidence_event_ids": [e["event_id"] for e in in_window],
            })
            break

print("Spraying findings:", len(spray_findings))
for f in spray_findings:
    print(" ", f["source_ip"], "failed against", f["account_count"], "accounts")


# Rule 3: success after repeated failures
correlated_findings = []
for f in findings:
    key = (f["username"], f["source_ip"])
    last_failure_time = failures[key][-1]["time"]
    for e in events:
        if (e["result"] == "success"
                and e["username"] == f["username"]
                and e["source_ip"] == f["source_ip"]
                and e["time"] > last_failure_time
                and e["time"] - last_failure_time <= WINDOW):
            correlated_findings.append({
                "rule": "success_after_repeated_failures",
                "username": f["username"],
                "source_ip": f["source_ip"],
                "failure_count": f["failure_count"],
                "evidence_event_ids": f["evidence_event_ids"] + [e["event_id"]],
                "explanation": f"{f['failure_count']} failed logins were followed by a successful login for the same account and source IP.",
                "next_step": "Verify whether the activity was expected and review activity after the successful login.",
            })
            break

print("Success-after-failures findings:", len(correlated_findings))
for c in correlated_findings:
    print(" ", c["username"], "from", c["source_ip"], "-", c["explanation"])


# Rule 4: successful login outside working hours (review only)
TIMEZONE = ZoneInfo("America/New_York")   # EXPERIMENT: was "UTC"
WORK_START = 8    # 8:00
WORK_END = 18     # 18:00 (6 PM)

review_findings = []
for e in events:
    if e["result"] == "success":
        local_time = e["time"].replace(tzinfo=ZoneInfo("UTC")).astimezone(TIMEZONE)
        if local_time.hour < WORK_START or local_time.hour >= WORK_END:
            review_findings.append({
                "rule": "outside_working_hours",
                "username": e["username"],
                "source_ip": e["source_ip"],
                "local_time": local_time.strftime("%Y-%m-%d %H:%M %Z"),
                "evidence_event_ids": [e["event_id"]],
                "explanation": "Successful login outside configured working hours. This does not establish compromise.",
                "next_step": "Confirm with the user whether the login was expected.",
            })

print("Outside-working-hours findings:", len(review_findings))
for r in review_findings[:5]:
    print(" ", r["username"], "from", r["source_ip"], "at", r["local_time"])
if len(review_findings) > 5:
    print("  ...and", len(review_findings) - 5, "more")