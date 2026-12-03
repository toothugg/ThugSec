
import hashlib
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
BASELINE = REPORT_DIR / "file_baseline.json"


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def collect_files(folder):
    results = {}

    for path in folder.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue

        if path.resolve() == BASELINE.resolve():
            continue

        try:
            relative_path = str(path.relative_to(folder))
            results[relative_path] = calculate_hash(path)
        except (OSError, PermissionError) as error:
            print(f"Could not read {path}: {error}")

    return results


def create_baseline(folder):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    files = collect_files(folder)

    with open(BASELINE, "w") as file:
        json.dump(files, file, indent=4)

    print(f"\nBaseline created successfully.")
    print(f"Files recorded: {len(files)}")
    print(f"Saved at: {BASELINE}")


def check_integrity(folder):
    if not BASELINE.exists():
        print("No baseline found. Create one first.")
        return

    with open(BASELINE, "r") as file:
        old_files = json.load(file)

    new_files = collect_files(folder)

    added = new_files.keys() - old_files.keys()
    deleted = old_files.keys() - new_files.keys()

    modified = [
        name for name in old_files.keys() & new_files.keys()
        if old_files[name] != new_files[name]
    ]

    print("\n--- INTEGRITY REPORT ---")

    for name in sorted(added):
        print("[ADDED]", name)

    for name in sorted(modified):
        print("[MODIFIED]", name)

    for name in sorted(deleted):
        print("[DELETED]", name)

    if not added and not modified and not deleted:
        print("No changes detected.")

    print("\nIntegrity check complete.")


def run_file_monitor():
    print("\n--- THUGSEC FILE INTEGRITY MONITOR ---")

    location = input("Enter folder to monitor: ").strip()

    if not location:
        print("Folder cannot be empty.")
        return

    folder = Path(location).expanduser().resolve()

    if not folder.is_dir():
        print("Directory does not exist.")
        return

    print("\n1. Create baseline")
    print("2. Check file integrity")

    choice = input("Choose an option: ").strip()

    if choice == "1":
        create_baseline(folder)

    elif choice == "2":
        check_integrity(folder)

    else:
        print("Invalid option.")


if __name__ == "__main__":
    run_file_monitor()

