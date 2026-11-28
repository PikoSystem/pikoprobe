# Security policy

PikoProbe agents run on servers that other people own, so we take reports about them seriously, especially anything that could turn a probe into a scanning, flooding or data-exfiltration tool.

## Reporting a vulnerability

Please report privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue.

Include the version, what you found, and how to reproduce it. We aim to reply within 3 working days.

## In scope

- Ways to make an agent run anything other than a signed, policy-checked measurement
- Bypasses of the target policy (private ranges, ports, rate budgets), including DNS rebinding
- Forging agent requests or controller schedules
- Leaks of probe IP addresses or keys through the UI or the public API
- Injection in the web UI or the ClickHouse and PostgreSQL queries

## Supported versions

Only the latest release receives fixes while the project is below 1.0.

## Abuse reports

If a PikoProbe probe measures your network and you want it to stop, contact the operator of that instance. For instances run by PikoSystem, use the same private reporting channel above.
