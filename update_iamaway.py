
from pathlib import Path

root = Path.cwd()

files = [
    root / "src/iamaway/cli.py",
    root / "src/iamaway/monitoring/events.py",
]

print("IAMAWAY PROJECT CHECK")
print("=" * 40)

for path in files:
    print(f"\nFile: {path}")

    if not path.exists():
        print("ERROR: File not found")
        continue

    print("Status: Found")
    print(f"Size: {path.stat().st_size} bytes")

print("\nDiagnostic completed. No files modified.")
