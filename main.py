from tools.security_monitor import show_security_monitor
import subprocess
import sys
from pathlib import Path

from tools.log_analyzer import run_log_analyzer
from tools.dashboard import show_dashboard
from tools.system_info import show_system_info

BASE_DIR = Path(__file__).resolve().parent


def banner():
    print("\n" + "=" * 45)
    print("          THUGSEC SECURITY CENTER")
    print("       PERSONAL CYBERSECURITY TOOLKIT")
    print("=" * 45)


def run_scanner():
    print("\n--- THUGSCANNER ---")

    target = input("Enter authorized target: ").strip()

    if not target:
        print("Target cannot be empty.")
        return

    try:
        start = int(input("Starting port: "))
        end = int(input("Ending port: "))

        if not 1 <= start <= end <= 65535:
            print("Invalid port range.")
            return

    except ValueError:
        print("Enter valid port numbers.")
        return

    scanner = BASE_DIR / "tools" / "scanner.py"

    if not scanner.exists():
        print("Scanner file not found.")
        return

    subprocess.run([
        sys.executable,
        str(scanner),
        target,
        "--start", str(start),
        "--end", str(end)
    ])


def run_password_checker():
    from tools.password_checker import check_password
    check_password()


def run_file_monitor():
    from tools.file_monitor import run_file_monitor as start_monitor
    start_monitor()


def main():
    while True:
        banner()

        print("1. Port Scanner")
        print("2. Password Strength Checker")
        print("3. File Integrity Monitor")
        print("4. Log Analyzer")
        print("5. Security Dashboard")
        print("6. System Information")
        print("7. Network Diagnostics")
        print("8. Security Monitor")
        print("9. Exit")

        choice = input("\nSelect a tool: ").strip()

        if choice == "1":
            run_scanner()

        elif choice == "2":
            run_password_checker()

        elif choice == "3":
            run_file_monitor()

        elif choice == "4":
            run_log_analyzer()

        elif choice == "5":
            show_dashboard()

        elif choice == "6":
            show_system_info()

        elif choice == "7":
            from tools.network_info import show_network_info
            show_network_info()

        elif choice == "8":
            show_security_monitor()

        elif choice == "9":
            print("Thank you for using ThugSec Security Center.")
            break

        else:
            print("Invalid selection.")

        if choice != "9":
            input("\nPress ENTER to return to the menu.")


if __name__ == "__main__":
    main()
