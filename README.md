# IamAway

Windows laptop security application built with Python.

## Features
- Owner PIN authentication
- Application-level Away Mode
- Windows DPAPI encryption
- Windows Event Log monitoring
- Security event detection
- Consent-based camera capture
- Optional Telegram notifications
- Protected retry queue

## Installation
`python
python -m pip install -e ".[dev]"
python -m iamaway init
python -m iamaway config-check
` 

## Usage
`python
python -m iamaway status
python -m iamaway away-on
python -m iamaway away-off
python -m iamaway events
` 

## Testing
83 automated tests passed in the development environment.

## Limitations
Away Mode does not lock Windows. Camera hardware and live Telegram delivery remain unvalidated.
