# Testing and Results

## What I tested

| Test | What it checks | Result |
|---|---|---|
| Planted brute force (carol, 6 failures) | Repeated-failure rule |  Detected |
| Brute force crossing an hour (bob, 9:58–10:02, 5 failures) | Rolling window across hour boundary; exactly at threshold |  Detected |
| 8 attempts against one account (erin) | Brute force vs. spraying distinction |  Detected as brute force, not spraying |
| Just under threshold (4 failures) | Threshold boundary |  Not flagged |
| Password spraying (1 IP, 10 accounts) | Multiple-account rule |  Detected |
| Success after failures (admin, 6 failures then success) | Correlation rule |  Detected |
| Successful login at 21:00 UTC (profile) | Working-hours rule |  Flagged for review |
| Ordinary password mistake (dave, 2 failures then success) | False positive check |  Not flagged |
| Messy log (broken JSON, missing field, bad timestamp, invalid result) | Input validation |  1 accepted, 4 rejected with reasons |
| Out-of-order events (5 scrambled failures) | Sorting before detection |  Detected |

## Time zone experiment

With the company time zone set to UTC, the working-hours rule produced 1 finding (profile).
When I changed it to America/New_York, it produced 223 findings, and profile's login
(4:00 PM New York time) was no longer flagged. Wrong configuration caused both false
positives (normal morning logins flagged) and a false negative (the real anomaly missed).

## Possible false positives

- **Shared IP addresses:** many employees behind one office network or VPN share an IP.
  If several people mistype passwords around the same time, the spraying rule could flag
  the office IP even though nobody is attacking.
- **Service accounts:** automated accounts can fail repeatedly when a stored password expires,
  which looks like brute force. They may also log in at night, triggering the working-hours rule.
- **Late-night work:** employees working late or in other time zones will trigger the
  working-hours rule. That's why it is a review finding, not proof of compromise.

## Limitations (what it could miss)

- **"Low and slow" attacks:** an attacker who stays under 5 failures per 10 minutes is not detected.
- **Distributed attacks:** brute force spread across many IPs is not caught, because the rule
  groups by user + IP.
- **Synthetic data:** all tests use generated logs, not real authentication logs.

## Note

Thresholds in this project (5 failures, 8 accounts, 10 minutes) are learning defaults,
not production recommendations.

## AI agent testing

- The triage agent correctly chose its own tools, followed the triage skill
  (High/Urgent for admin), and connected related attacks across accounts.
- **Counting errors:** in early runs, the agent miscounted failures (e.g., 10 instead of 8).
  I added exact totals computed by Python to each tool result, which fixed 3 of 4 counts.
  One count was still off by one, because the agent counted a subset of events itself.
  Lesson: AI triage reports must be verified by an analyst; counts should come from code.
- **Missed leads:** in one run, the agent noted a related IP but didn't investigate it.
- **Step limits:** with a low token/step limit, the agent stopped before writing its report.
  Raising the limits fixed it, but it's a tradeoff between completeness and cost.