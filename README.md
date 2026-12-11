# IamAway

IamAway is a local-first Windows laptop security application written in Python. It provides owner authentication, an application-level Away Mode, Windows Event Log inspection, basic event classification, and consent-based camera capture.

## Features

- Owner PIN authentication with PBKDF2 password hashing and failed-attempt lockout
- One-time recovery codes with rotation after recovery
- Windows DPAPI protection for locally stored authentication and queue data
- Application-level Away Mode with local event history
- Read-only Windows Event Log collection
- Explicitly started background polling of Security and System logs
- Local JSONL alerts for newly observed suspicious service and authentication-related events
- Metadata-based event classification and repeated failed-login detection
- Explicit-consent, foreground-only camera capture
- Rotating logs with basic secret redaction

Optional notification modules are present in the source tree but are not part of the core CLI workflow.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or newer
- A terminal (PowerShell is recommended)

Windows DPAPI is used for protected local data. The DPAPI-backed security features are therefore intended to run on Windows.

## Installation

Open PowerShell in the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Initialize the application and validate its configuration:

```powershell
python -m iamaway init
python -m iamaway config-check
python -m iamaway status
```

## First-time owner setup

Create an owner PIN and store the displayed recovery code somewhere safe. The recovery code is shown only once.

```powershell
python -m iamaway owner-setup
```

If the PIN is lost, use the recovery code to set a new PIN. A replacement recovery code will be generated.

```powershell
python -m iamaway owner-recover
```

## Commands

```powershell
# Application status and local event history
python -m iamaway status
python -m iamaway events

# Start, inspect, and stop background monitoring (Windows only)
python -m iamaway monitoring-start
python -m iamaway monitoring-status
python -m iamaway monitoring-stop

# Enable or disable application-level Away Mode
python -m iamaway away-on
python -m iamaway away-off

# Read recent Windows Event Log metadata
python -m iamaway windows-events
python -m iamaway windows-events --log Security --limit 50

# Classify events and look for repeated failed logons
python -m iamaway detect --log Security --limit 50 --threshold 5 --window 5

# Capture a photo only after obtaining explicit consent
python -m iamaway camera-capture "C:\Users\Public\iamaway-capture.jpg" --consent
```

The Windows Event Log command may require an elevated terminal to read the Security log. Background monitoring polls the Security and System logs every 15 seconds by default (configurable from 5 to 300 seconds). On first start it records a baseline and does not alert on older events. Alerts are written to `%LOCALAPPDATA%\\IamAway\\monitor_alerts.jsonl`. The worker is not installed as a Windows service and does not start automatically at sign-in. Stop it with `monitoring-stop`.

## Camera support

Camera capture requires OpenCV:

```powershell
python -m pip install opencv-python
```

Capture is foreground-only, requires the explicit `--consent` flag, and releases the camera after the capture attempt.

## Tests

Run the automated test suite:

```powershell
python -m pytest -q
```

GitHub Actions runs the test suite on Windows with Python 3.10, 3.11, 3.12, and 3.13.

## Security notes and limitations

- Away Mode is an application state; it does **not** lock Windows, prevent physical access, or replace Windows sign-in and screen-lock settings.
- Background monitoring polls the most recent 100 events from each supported log. A large burst of more than 100 new events between polls can cause older unseen entries to be missed.
- Event detection uses event metadata and simple rules. It is not a full endpoint detection and response (EDR) product and may produce incomplete results.
- Background monitoring records local alerts only; it does not automatically block, quarantine, or remediate activity.
- Access to Windows Security logs depends on the current account's permissions.
- Camera hardware availability and driver behavior vary by device.
- Protect the one-time recovery code as carefully as the owner PIN.
- Review the source and test results on the target Windows machine before relying on the application.
