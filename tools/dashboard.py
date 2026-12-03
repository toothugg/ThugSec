
from pathlib import Path
from datetime import datetime

# ThugSec project directory
BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = BASE_DIR / "tools"
REPORT_DIR = BASE_DIR / "reports"


def check_status(filename):
    path = TOOLS_DIR / filename

    if path.is_file():
        return "READY"
    return "MISSING"


def show_reports():
    print("\n--- SECURITY REPORTS ---")

    if not REPORT_DIR.exists():
        print("Reports directory not found.")
        return

    reports = sorted(
        REPORT_DIR.glob("*"),
        key=lambda item: item.stat().st_mtime,
        reverse=True
    )

    if not reports:
        print("No reports generated yet.")
        return

    for report in reports[:5]:
        if report.is_file():
            modified = datetime.fromtimestamp(
                report.stat().st_mtime
            )
            print(f"{report.name} | {modified:%Y-%m-%d %H:%M}")


def show_log_summary():
    print("\n--- LATEST LOG ANALYSIS ---")

    log_report = REPORT_DIR / "log_analysis.txt"

    if not log_report.is_file():
        print("No log analysis report available.")
        return

    try:
        content = log_report.read_text(
            encoding="utf-8",
            errors="replace"
        )

        for line in content.splitlines()[:10]:
            print(line)

    except OSError as error:
        print(f"Could not read report: {error}")


def show_dashboard():
    print("\n" + "=" * 48)
    print("          THUGSEC SECURITY CENTER")
    print("       PERSONAL CYBERSECURITY TOOLKIT")
    print("=" * 48)

    print(f"\nProject: {BASE_DIR.name}")
    print(f"Date: {datetime.now():%Y-%m-%d %H:%M:%S}")

    tools = {
    "Port Scanner": "scanner.py",
    "Password Checker": "password_checker.py",
    "File Integrity Monitor": "file_monitor.py",
    "Log Analyzer": "log_analyzer.py",
    "System Information": "system_info.py",
}

    print("\n--- TOOL STATUS ---")

    ready = 0

    for name, filename in tools.items():
        status = check_status(filename)

        if status == "READY":
            ready += 1

        print(f"{name}: {status}")

    print(f"\nInstalled tools: {ready}/{len(tools)}")

    show_reports()
    show_log_summary()

    print("\n" + "=" * 48)
    print("         THUGSEC DASHBOARD COMPLETE")
    print("=" * 48)


def show_dashboard():
    tools = {
    "Port Scanner": "scanner.py",
    "Password Checker": "password_checker.py",
    "File Integrity Monitor": "file_monitor.py",
    "Log Analyzer": "log_analyzer.py",
    "System Information": "system_info.py",
    "Network Diagnostics": "network_info.py",
    "Security Monitor": "security_monitor.py",
}
    print("\n--- TOOL STATUS ---")

    ready = 0

    for name, filename in tools.items():
        status = check_status(filename)

        if status == "READY":
            ready += 1

        print(f"{name}: {status}")

    print("\n--------------------------")
    print(f"Tools ready: {ready}/{len(tools)}")
    print("--------------------------")


if __name__ == "__main__":
    show_dashboard()
