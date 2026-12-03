
import platform
import socket
import time
from datetime import datetime
from pathlib import Path

import psutil

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_FILE = REPORT_DIR / "security_monitor.txt"

def get_cpu_usage():
    try:
        return psutil.cpu_percent(interval=1)
    except (PermissionError, OSError):
        return None
def check_network():
    try:
        connection = socket.create_connection(
            ("1.1.1.1", 53), timeout=3
        )
        connection.close()
        return "CONNECTED"
    except OSError:
        return "NOT CONNECTED"


def get_processes():
    processes = []

    for process in psutil.process_iter(
        ["pid", "name", "memory_percent", "status"]
    ):
        try:
            info = process.info
            processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    processes.sort(
        key=lambda item: item.get("memory_percent") or 0,
        reverse=True
    )

    return processes[:5]


def show_security_monitor():
    REPORT_DIR.mkdir(exist_ok=True)

    print("\n" + "=" * 45)
    print("       THUGSEC SECURITY MONITOR")
    print("=" * 45)

    cpu_usage = get_cpu_usage()
    cpu_display = f"{cpu_usage}%" if cpu_usage is not None else "Unavailable"
    
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(BASE_DIR))
    network = check_network()

    results = [
        "THUGSEC SECURITY MONITOR",
        "=" * 35,
        f"Date: {datetime.now()}",
        f"Device OS: {platform.system()}",
        f"CPU Usage: {cpu_usage}%",
        f"RAM Usage: {memory.percent}%",
        f"Disk Usage: {disk.percent}%",
        f"Network: {network}",
        "",
        "TOP 5 PROCESSES BY MEMORY",
        "-" * 35
    ]

    print(f"\nCPU Usage: {cpu_display}")
    print(f"RAM Usage: {memory.percent}%")
    print(f"Disk Usage: {disk.percent}%")
    print(f"Network: {network}")

    print("\nTOP 5 RUNNING PROCESSES")
    print("-" * 35)

    for process in get_processes():
        name = process.get("name") or "Unknown"
        pid = process.get("pid", "N/A")
        usage = process.get("memory_percent") or 0

        line = f"PID: {pid} | {name} | RAM: {usage:.2f}%"
        print(line)
        results.append(line)

    REPORT_FILE.write_text(
        "\n".join(results) + "\n",
        encoding="utf-8"
    )

    print("\n" + "=" * 45)
    print(f"Report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    show_security_monitor()

