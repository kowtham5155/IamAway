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
