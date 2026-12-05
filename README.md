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
├── evidence/
├── scripts/
├── tests/
├── INC-001.md
├── README.md
└── .gitignore
```

## Technologies

- Ubuntu Linux
- Python 3
- journalctl
- Regular Expressions
- Git

## Current Implementation

- Linux authentication log collection.
- Authentication failure detection.
- Service classification: login, sudo and su.
- Four automated unit tests.

## Incident Reports

| ID | Description | Classification |
|---|---|---|
| INC-001 | Local authentication failures | Benign activity |

## Disclaimer

This is an educational cybersecurity lab using an isolated virtual machine and controlled activities.
