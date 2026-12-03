
import re
from pathlib import Path
from collections import Counter
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

FAILED_PATTERNS = [
    "failed password",
    "authentication failure",
    "login failed",
    "invalid user",
    "failed login",
]

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


def analyze_log(file_path):
    path = Path(file_path).expanduser()

    if not path.is_file():
        print("Error: Log file does not exist.")
        return

    try:
        lines = path.read_text(
            encoding="utf-8",
            errors="replace"
        ).splitlines()
    except OSError as error:
        print(f"Could not read log: {error}")
        return

    failed_logins = 0
    warnings = 0
    errors = 0
    ip_counts = Counter()

    for line in lines:
        lower_line = line.lower()

        if any(pattern in lower_line
               for pattern in FAILED_PATTERNS):
            failed_logins += 1

            match = IP_PATTERN.search(line)

            if match:
                ip_counts[match.group()] += 1

        if "warning" in lower_line:
            warnings += 1

        if "error" in lower_line:
            errors += 1

    print("\n========== THUGSEC LOG REPORT ==========")
    print(f"Log file: {path.name}")
    print(f"Total events: {len(lines)}")
    print(f"Failed login events: {failed_logins}")
    print(f"Warnings: {warnings}")
    print(f"Errors: {errors}")

    print("\n--- Failed Login IP Addresses ---")

    if ip_counts:
        for ip, count in ip_counts.most_common():
            status = (
                "REVIEW"
                if count >= 3
                else "OBSERVE"
            )
            print(f"{ip}: {count} attempts [{status}]")
    else:
        print("No IP addresses found in failed login events.")

    print("\n--- Analysis Complete ---")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / "log_analysis.txt"

    with report_path.open("w", encoding="utf-8") as report:
        report.write("THUGSEC LOG ANALYSIS REPORT\n")
        report.write(f"Date: {datetime.now()}\n")
        report.write(f"File: {path.name}\n")
        report.write(f"Total events: {len(lines)}\n")
        report.write(f"Failed logins: {failed_logins}\n")
        report.write(f"Warnings: {warnings}\n")
        report.write(f"Errors: {errors}\n")

        for ip, count in ip_counts.most_common():
            report.write(f"{ip}: {count} failed attempts\n")

    print(f"\nReport saved: {report_path}")


def run_log_analyzer():
    print("\n--- THUGSEC LOG ANALYZER ---")

    default_file = BASE_DIR / "sample_logs" / "auth.log"

    file_path = input(
        f"Enter log file path [{default_file}]: "
    ).strip()

    if not file_path:
        file_path = str(default_file)

    analyze_log(file_path)


if __name__ == "__main__":
    run_log_analyzer()

