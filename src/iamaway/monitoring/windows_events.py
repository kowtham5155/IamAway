
"""Read-only Windows event log integration."""

import json
import subprocess
import xml.etree.ElementTree as ET


ALLOWED_LOGS = {"System", "Security", "Application"}

LEVEL_NAMES = {
    1: "Critical",
    2: "Error",
    3: "Warning",
    4: "Information",
    5: "Verbose",
}


class WindowsEventError(Exception):
    """Raised when Windows event log access fails."""


def read_windows_events(
    log_name: str = "System",
    limit: int = 20
) -> list[dict]:
    """Read limited Windows event metadata using wevtutil."""

    if log_name not in ALLOWED_LOGS:
        raise WindowsEventError("Unsupported Windows event log.")

    if type(limit) is not int or not 1 <= limit <= 100:
        raise WindowsEventError("Limit must be between 1 and 100.")

    try:
        result = subprocess.run(
            [
                "wevtutil.exe",
                "qe",
                log_name,
                f"/c:{limit}",
                "/rd:true",
                "/f:xml",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WindowsEventError(
            "Unable to read Windows events."
        ) from exc

    if result.returncode != 0:
        raise WindowsEventError(
            result.stderr.strip() or "Windows event query failed."
        )

    output = result.stdout.strip()

    if not output:
        return []

    # Retain compatibility with existing mocked JSON responses.
    if output.startswith("{") or output.startswith("["):
        try:
            data = json.loads(output)
        except json.JSONDecodeError as exc:
            raise WindowsEventError(
                "Windows returned invalid event data."
            ) from exc

        return data if isinstance(data, list) else [data]

    try:
        root = ET.fromstring(f"<Events>{output}</Events>")
    except ET.ParseError as exc:
        raise WindowsEventError(
            "Windows returned invalid event XML."
        ) from exc

    events = []

    for event in root.findall(".//{*}Event"):
        system = event.find("{*}System")

        if system is None:
            continue

        provider = system.find("{*}Provider")
        event_id = system.find("{*}EventID")
        level = system.find("{*}Level")
        timestamp = system.find("{*}TimeCreated")
        record_id = system.find("{*}EventRecordID")

        try:
            parsed_id = int(event_id.text) if event_id is not None else None
            parsed_level = int(level.text) if level is not None else None
            parsed_record = int(record_id.text) if record_id is not None else None
        except (ValueError, TypeError):
            continue

        if parsed_id is None:
            continue

        events.append({
            "TimeCreated": (
                timestamp.attrib.get("SystemTime")
                if timestamp is not None else None
            ),
            "Id": parsed_id,
            "ProviderName": (
                provider.attrib.get("Name")
                if provider is not None else None
            ),
            "LevelDisplayName": LEVEL_NAMES.get(
                parsed_level, "Unknown"
            ),
            "RecordId": parsed_record,
        })

    return events
