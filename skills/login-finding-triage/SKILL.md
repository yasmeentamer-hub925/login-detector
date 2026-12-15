---
name: login-finding-triage
description: Investigates logins (brute force, password spraying, odd-hour, and success after failure). Writes a triage report. Use when asked to triage, explain a login alert, or if a login is suspicious.
---

# Login Finding Triage

## Instructions

1. **Understand the finding**
   - Identify the finding type, the user(s), the source IP, and when it happened.

2. **Check for signs it is more serious**
   - Did the attacker have a successful login after the failures?
   - Is the targeted account an admin or other privileged account?
   - Did the same IP try to log in to many different accounts?

3. **Check for signs it might be a false positive**
   - Could the IP be shared, such as an office network or VPN?
   - Could it be a service account failing because of an expired password?
   - Could the user simply be working late or from another time zone?

4. **Rate the severity**
   - **High:** multiple failures followed by a success
   - **Medium:** multiple failures from one IP with no success
   - **Low:** odd-hour login with no other warning signs
   - Raise the severity one level if the target is an admin account. If it is already High, keep it High and mark it urgent.


5. **Write the triage report**
   - Include the severity, the reason for suspicion, and recommended next steps.

   