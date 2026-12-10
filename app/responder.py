"""Module 4 - Incident Response Engine.

Maps each detected alert to a playbook structured around the NIST incident
response lifecycle (containment -> eradication -> recovery -> post-incident).
"""
from __future__ import annotations

SLA = {"Critical": "Respond within 15 minutes", "High": "Respond within 1 hour",
       "Medium": "Respond within 4 hours", "Low": "Review within 24 hours"}

PLAYBOOKS = {
    "BRUTE_FORCE": {
        "containment": ["Block source IP {ip} at the firewall / fail2ban.",
                        "Temporarily lock the targeted account(s) if the attack is still active."],
        "eradication": ["Check whether any login succeeded from {ip} after the failures.",
                        "Enforce key-based SSH authentication and disable password auth."],
        "recovery": ["Force a password reset for targeted accounts.", "Re-enable accounts after verification."],
        "post_incident": ["Add rate limiting (MaxAuthTries, fail2ban) and enable MFA.",
                          "Add {ip} to the threat-intel watch list."],
    },
    "USER_ENUMERATION": {
        "containment": ["Block or rate-limit source IP {ip}."],
        "eradication": ["Review auth logs for the same IP across other hosts."],
        "recovery": ["No recovery needed unless a valid account was guessed."],
        "post_incident": ["Disable SSH banner details and restrict SSH to a VPN / allow-list."],
    },
    "COMPROMISED_LOGIN": {
        "containment": ["Immediately disable account '{user}' and kill its active sessions.",
                        "Block source IP {ip}.", "Isolate host {host} from the network if suspicious activity continues."],
        "eradication": ["Review commands run by '{user}' since the login; look for persistence (cron, SSH keys, new users).",
                        "Rotate every credential and key that '{user}' could access."],
        "recovery": ["Restore affected files from a known-good backup; rebuild the host if integrity is doubtful.",
                     "Re-enable the account only after a password reset and MFA enrollment."],
        "post_incident": ["Open an incident ticket and run a root-cause review.", "Tune detection thresholds based on this attack."],
    },
    "PRIV_ESC_COMMAND": {
        "containment": ["Contact '{user}' to confirm the command was legitimate.",
                        "If not confirmed, suspend '{user}' and revoke sudo rights."],
        "eradication": ["Audit /etc/passwd, /etc/sudoers and authorized_keys for unauthorized changes."],
        "recovery": ["Revert any unauthorized configuration changes on {host}."],
        "post_incident": ["Apply least-privilege sudoers rules and log command arguments centrally."],
    },
    "PRIV_ESC_FAILED": {
        "containment": ["Contact '{user}' to verify the activity.", "Temporarily restrict the account if unverified."],
        "eradication": ["Check '{user}' for other suspicious activity (new logins, file access)."],
        "recovery": ["Reset the password of '{user}' if compromise is suspected."],
        "post_incident": ["Review sudoers membership; remove unneeded privileges."],
    },
    "PRIV_GROUP_CHANGE": {
        "containment": ["Remove '{user}' from the privileged group until the change is approved."],
        "eradication": ["Identify who made the change and from which session.", "Audit other recent account changes on {host}."],
        "recovery": ["Restore group memberships from the approved baseline."],
        "post_incident": ["Require change tickets for privileged-group changes and alert on them."],
    },
    "NEW_ACCOUNT": {
        "containment": ["Verify '{user}' was created through an approved request; disable it if not."],
        "eradication": ["Check who created it and review that actor's session."],
        "recovery": ["Delete the account and its home directory if unauthorized."],
        "post_incident": ["Alert on all account-creation events outside change windows."],
    },
    "ML_ANOMALY": {
        "containment": ["Review all activity from {ip}; rate-limit or block it if it cannot be explained."],
        "eradication": ["Check which accounts {ip} used and whether those logins were expected.",
                        "Look for the same behaviour from {ip} on other hosts."],
        "recovery": ["Reset credentials of any account that {ip} used unexpectedly."],
        "post_incident": ["If this is a new attack pattern, convert it into a dedicated detection rule."],
    },
    "OFF_HOURS_LOGIN": {
        "containment": ["Confirm with '{user}' that the login from {ip} was expected."],
        "eradication": ["If unexpected, terminate the session and reset the password."],
        "recovery": ["Re-enable access after identity verification."],
        "post_incident": ["Consider time-based access policies or MFA step-up for off-hours logins."],
    },
}

PHASE_TITLES = [("containment", "Containment"), ("eradication", "Eradication"),
                ("recovery", "Recovery"), ("post_incident", "Post-Incident")]


def recommend(alert: dict) -> dict:
    ctx = {k: (alert.get(k) or "N/A") for k in ("ip", "user", "host")}
    book = PLAYBOOKS[alert["rule"]]
    phases = [{"phase": title, "steps": [s.format(**ctx) for s in book[key]]} for key, title in PHASE_TITLES]
    if alert["severity"] in ("Critical", "High"):
        phases[0]["steps"].insert(0, "Escalate to Tier-2 / incident commander and open an incident ticket.")
    alert["response"] = {"sla": SLA[alert["severity"]], "phases": phases}
    return alert


def recommend_all(alerts: list[dict]) -> list[dict]:
    return [recommend(a) for a in alerts]
