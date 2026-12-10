"""Consent-based, foreground-only camera capture."""

from pathlib import Path


class CameraError(Exception):
    pass


def capture_photo(
    destination: str | Path,
    consent: bool = False,
    camera_index: int = 0,
) -> Path:
    if consent is not True:
        raise CameraError("Explicit camera consent is required.")

    try:
        import cv2
    except ImportError as exc:
        raise CameraError(
            "OpenCV is missing. Install it with: "
            "python -m pip install opencv-python"
        ) from exc

    output = Path(destination).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    print("IamAway camera is ACTIVE. Capture is visible and foreground-only.")

    camera = cv2.VideoCapture(camera_index)

    try:
        if not camera.isOpened():
            raise CameraError("Unable to open the camera.")

        success, frame = camera.read()

        if not success or frame is None:
            raise CameraError("Unable to capture a camera frame.")

        if not cv2.imwrite(str(output), frame):
            raise CameraError("Unable to save the captured photo.")

        return output
    finally:
        camera.release()
