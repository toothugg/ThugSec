
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def banner():
    print("\n" + "=" * 45)
    print("          THUGSEC TOOLKIT v1.0")
    print("       PERSONAL SECURITY TOOL SUITE")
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


def main():
    while True:
        banner()

        print("1. Port Scanner")
        print("2. Password Strength Checker")
        print("3. File Integrity Monitor (coming soon)")
        print("4. Log Analyzer (coming soon)")
        print("5. Exit")

        choice = input("\nSelect a tool: ").strip()

        if choice == "1":
            run_scanner()

        elif choice == "2":
            run_password_checker()

        elif choice == "3":
            print("File Integrity Monitor is coming soon.")

        elif choice == "4":
            print("Log Analyzer is coming soon.")

        elif choice == "5":
            print("Thank you for using ThugSec Toolkit.")
            break

        else:
            print("Invalid selection.")

        input("\nPress ENTER to return to the menu.")


if __name__ == "__main__":
    main()

