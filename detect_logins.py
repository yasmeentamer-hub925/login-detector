import argparse
import json
import os
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

# ---------- Command-line options ----------
parser = argparse.ArgumentParser(
    description="Detect suspicious login activity in authentication logs."
)
parser.add_argument(
    "--input", default="data/auth_events.jsonl", help="Path to the JSON Lines log file"
)
parser.add_argument(
    "--output",
    default="reports/findings.json",
    help="Where to save the findings report",
)
parser.add_argument(
    "--threshold", type=int, default=5, help="Failures needed for a brute-force finding"
)
parser.add_argument(
    "--timezone", default="UTC", help="Company time zone for working-hours checks"
)
args = parser.parse_args()

REQUIRED_FIELDS = ["event_id", "timestamp", "username", "source_ip", "result", "host"]

# ---------- Load and validate events ----------
events = []
rejected = []

with open(args.input, "r") as f:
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
            rejected.append(
                {"line": line_number, "reason": "missing fields: " + ", ".join(missing)}
            )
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


# ---------- Group failures by (username, source_ip) ----------
failures = {}
for e in events:
    if e["result"] == "failure":
        key = (e["username"], e["source_ip"])
        if key not in failures:
            failures[key] = []
        failures[key].append(e)


# ---------- Rule 1: repeated failures (brute force) ----------
THRESHOLD = args.threshold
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
            findings.append(
                {
                    "rule": "repeated_failures",
                    "username": key[0],
                    "source_ip": key[1],
                    "failure_count": len(in_window),
                    "evidence_event_ids": [e["event_id"] for e in in_window],
                    "explanation": f"{len(in_window)} failed logins for the same account and source IP within 10 minutes.",
                    "next_step": "Check whether the account was accessed and consider blocking the source IP.",
                }
            )
            break


# ---------- Rule 2: password spraying ----------
ip_failures = {}
for e in events:
    if e["result"] == "failure":
        ip = e["source_ip"]
        if ip not in ip_failures:
            ip_failures[ip] = []
        ip_failures[ip].append(e)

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
            spray_findings.append(
                {
                    "rule": "password_spraying",
                    "source_ip": ip,
                    "account_count": len(usernames),
                    "accounts": sorted(usernames),
                    "evidence_event_ids": [e["event_id"] for e in in_window],
                    "explanation": f"One IP failed against {len(usernames)} different accounts within 10 minutes.",
                    "next_step": "Block the source IP and check whether any targeted account had a successful login.",
                }
            )
            break


# ---------- Rule 3: success after repeated failures ----------
correlated_findings = []
for f in findings:
    key = (f["username"], f["source_ip"])
    last_failure_time = failures[key][-1]["time"]
    for e in events:
        if (
            e["result"] == "success"
            and e["username"] == f["username"]
            and e["source_ip"] == f["source_ip"]
            and e["time"] > last_failure_time
            and e["time"] - last_failure_time <= WINDOW
        ):
            correlated_findings.append(
                {
                    "rule": "success_after_repeated_failures",
                    "username": f["username"],
                    "source_ip": f["source_ip"],
                    "failure_count": f["failure_count"],
                    "evidence_event_ids": f["evidence_event_ids"] + [e["event_id"]],
                    "explanation": f"{f['failure_count']} failed logins were followed by a successful login for the same account and source IP.",
                    "next_step": "Verify whether the activity was expected and review activity after the successful login.",
                }
            )
            break


# ---------- Rule 4: successful login outside working hours ----------
TIMEZONE = ZoneInfo(args.timezone)
WORK_START = 8  # 8:00
WORK_END = 18  # 18:00 (6 PM)

review_findings = []
for e in events:
    if e["result"] == "success":
        local_time = e["time"].replace(tzinfo=ZoneInfo("UTC")).astimezone(TIMEZONE)
        if local_time.hour < WORK_START or local_time.hour >= WORK_END:
            review_findings.append(
                {
                    "rule": "outside_working_hours",
                    "username": e["username"],
                    "source_ip": e["source_ip"],
                    "local_time": local_time.strftime("%Y-%m-%d %H:%M %Z"),
                    "evidence_event_ids": [e["event_id"]],
                    "explanation": "Successful login outside configured working hours. This does not establish compromise.",
                    "next_step": "Confirm with the user whether the login was expected.",
                }
            )


# ---------- Save the JSON report ----------
all_findings = findings + spray_findings + correlated_findings + review_findings

report = {
    "input_file": args.input,
    "settings": {
        "threshold": THRESHOLD,
        "window_minutes": 10,
        "timezone": args.timezone,
    },
    "events_accepted": len(events),
    "events_rejected": len(rejected),
    "rejected_lines": rejected,
    "findings": all_findings,
}

os.makedirs(os.path.dirname(args.output), exist_ok=True)
with open(args.output, "w") as f:
    json.dump(report, f, indent=2)


# ---------- Readable terminal summary ----------
print("=" * 50)
print("LOGIN DETECTOR REPORT")
print("=" * 50)
print("Input file:       ", args.input)
print("Events accepted:  ", len(events))
print("Events rejected:  ", len(rejected))
print()
print("Brute force:              ", len(findings))
print("Password spraying:        ", len(spray_findings))
print("Success after failures:   ", len(correlated_findings))
print("Outside working hours:    ", len(review_findings))
print()
for f in all_findings:
    who = f.get("username", f["source_ip"])
    print(f"[{f['rule']}] {who}: {f['explanation']}")
print()
print("Full report saved to:", args.output)
