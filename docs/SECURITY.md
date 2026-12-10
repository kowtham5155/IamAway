# Security Documentation

## Security Measures
- Owner PIN verification using PBKDF2-HMAC-SHA256.
- Windows DPAPI protection for supported local sensitive data.
- Temporary lockout after repeated failed recovery attempts.
- Read-only Windows Event Log metadata collection.
- Explicit consent before camera capture.
- Secret-conscious application logging.

## Limitations
- DPAPI does not protect against malware running as the same Windows user.
- Away Mode does not lock Windows.
- Event detection can produce false positives.
- Security log access may require administrator privileges.
- Camera hardware and live Telegram delivery have not been validated.

IamAway is an educational project and does not replace antivirus or endpoint security software.
