# SOC Incident Investigation

**Organization:** TOKKITECH  
**Project:** Linux Authentication Log Analysis  
**Status:** In Development  
**Version:** 1.0

## Overview

This project focuses on collecting, analyzing and classifying Linux authentication events through system logs and Python-based detection.

## Objectives

- Investigate Linux authentication events.
- Identify failed authentication attempts.
- Distinguish local and remote authentication activity.
- Develop automated log detection.
- Validate detection logic through automated tests.

## Project Structure

```text
soc-incident-investigation/
├── data/sample_logs/   # synthetic logs for demonstration
├── scripts/            # detector
├── tests/              # automated tests
├── INC-001.md
├── README.md
└── .gitignore
```

Real evidence stays local in `evidence/` and is not published.

## Usage

```bash
python3 scripts/auth_log_detector.py                      # synthetic sample
python3 scripts/auth_log_detector.py evidence/my.log      # your own log
python3 -m unittest discover -s tests -v                  # tests
```

Collect real events with:

```bash
mkdir -p evidence
sudo journalctl -t sshd -t sudo -t su -t login --since "30 min ago" -o short-iso --no-pager > evidence/my.log
```

## Detection Rules

| Rule | Condition | Severity | MITRE ATT&CK |
|---|---|---|---|
| SSH_BRUTE_FORCE | 5+ SSH failures from one IP within 5 minutes | Medium | T1110.001 Password Guessing |
| SSH_SUCCESS_AFTER_BRUTE_FORCE | Successful SSH login from that IP while the threshold is still met | High | T1078 Valid Accounts (to be confirmed by investigation) |

## Known Limitations

- Counts logged events, not typed passwords (sudo may log several attempts once).
- Attacks spread across many IPs or slower than the window are not detected.
- rsyslog "message repeated N times" lines are not expanded.
- The classic timestamp format has no year, so logs crossing New Year are not ordered correctly.

## Technologies

- Ubuntu Linux
- Python 3
- journalctl
- Regular Expressions
- Git

## Current Implementation

- Parsing of SSH, login, sudo and su authentication events.
- Event timeline with user and source IP.
- Two SSH detection rules with severity.
- Automated unit tests.

## Incident Reports

| ID | Description | Classification |
|---|---|---|
| INC-001 | Local authentication failures | Benign activity |

## Disclaimer

This is an educational cybersecurity lab using an isolated virtual machine and controlled activities.
