# System Architecture

IamAway uses a modular Python architecture.

## Components
- CLI: Handles user commands.
- Core: Manages authentication and Away Mode.
- Monitoring: Reads Windows event metadata and classifies events.
- Notifications: Handles Telegram delivery and retry queues.
- Utils: Provides encryption, validation and path management.

## Workflow
1. User executes a CLI command.
2. CLI validates the requested operation.
3. Authentication is checked when required.
4. Core modules update application state.
5. Monitoring modules process selected events.
6. Optional notification modules handle delivery.

## Storage
Application data is stored in the Windows user's local application data directory.
