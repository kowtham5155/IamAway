# IamAway User Guide

## Installation
Run these commands from the project directory:

    python -m pip install -e ".[dev]"
    python -m iamaway init
    python -m iamaway config-check

## Basic Commands

    python -m iamaway status
    python -m iamaway owner-setup
    python -m iamaway away-on
    python -m iamaway away-off
    python -m iamaway events

## Background Monitoring

Start the explicit Windows background worker:

    python -m iamaway monitoring-start
    python -m iamaway monitoring-status

Stop it when monitoring is no longer needed:

    python -m iamaway monitoring-stop

The worker polls the Security and System event logs every 15 seconds by default. The interval can be set in the application config to an integer from 5 to 300 seconds. The first poll establishes a baseline, so older events are not treated as new alerts. Local alerts are appended to `%LOCALAPPDATA%\\IamAway\\monitor_alerts.jsonl`.

The worker does not install itself as a Windows service, does not auto-start at sign-in, and does not take automatic response actions. Security log permissions may require running PowerShell as Administrator.

## Windows Events

    python -m iamaway windows-events --log System --limit 20
    python -m iamaway detect --log Security --limit 50

Security log access may require an elevated PowerShell session.

## Optional Features
Camera capture requires explicit consent and compatible hardware.
Telegram notifications require valid bot credentials and network access.

## Help

    python -m iamaway --help

Away Mode is application-level only. It does not lock Windows.
