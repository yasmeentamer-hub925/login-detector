# Login Detector

A Python tool that analyzes authentication logs and flags suspicious login activity,
including brute-force attacks, password spraying, successful logins after repeated
failures, and logins outside working hours. Each finding includes the supporting
events, an explanation, and a recommended next step.

## What it detects

| Rule | What it looks for | Default setting |
|---|---|---|
| Repeated failures (brute force) | Many failed logins for one account from one IP | 5+ failures within 10 minutes |
| Password spraying | One IP failing against many different accounts | 8+ accounts within 10 minutes |
| Success after repeated failures | A successful login right after a brute-force finding | Within 10 minutes of the last failure |
| Outside working hours | Successful logins outside a configured work window (review only) | Before 8:00 or after 18:00 |

Before detection, every log line is validated (readable JSON, required fields,
valid result, real timestamp). Bad lines are rejected with a reason instead of
silently dropped.

## Setup

Requires Python 3.9 or newer. No extra packages needed.

```bash
git clone https://github.com/yasmeentamer-hub925/login-detector.git
cd login-detector
python3 -m venv .venv
source .venv/bin/activate
```

## Usage

**1. Generate synthetic login data** (500+ events with planted attack scenarios):

```bash
python generate_events.py
```

**2. Run the detector:**

```bash
python detect_logins.py --input data/auth_events.jsonl --output reports/findings.json
```

**Options:**

| Option | Default | Description |
|---|---|---|
| `--input` | `data/auth_events.jsonl` | Log file to analyze |
| `--output` | `reports/findings.json` | Where to save the report |
| `--threshold` | `5` | Failures needed for a brute-force finding |
| `--timezone` | `UTC` | Company time zone for working-hours checks |

## Example finding

```json
{
  "rule": "success_after_repeated_failures",
  "username": "admin",
  "source_ip": "198.51.100.21",
  "failure_count": 6,
  "explanation": "6 failed logins were followed by a successful login for the same account and source IP.",
  "next_step": "Verify whether the activity was expected and review activity after the successful login."
}
```

## Testing

The generator plants known scenarios and writes an answer key to
`data/answer_key.json`. All planted attacks are detected, and an ordinary
password mistake is not flagged. See [TESTING.md](TESTING.md) for full results,
false-positive risks, and limitations.

## Project structure

```
login-detector/
├── generate_events.py          # Creates synthetic logs with planted attacks
├── detect_logins.py            # Validates logs and runs the detection rules
├── data/                       # Generated logs, answer key, test files
├── reports/                    # Findings reports (JSON)
├── skills/login-finding-triage # Claude skill for triaging findings
├── TESTING.md                  # Test results and limitations
└── README.md
```

## What's next

- An AI agent that investigates each finding and writes a triage report,
  using the `login-finding-triage` skill as its playbook
- Testing the agent against prompt injection hidden in log data

## Notes

- All data is synthetic, using documentation IP ranges (192.0.2.x, 198.51.100.x).
- Thresholds are learning defaults, not production recommendations.
- Built as a learning project while learning Python, with AI-assisted guidance.