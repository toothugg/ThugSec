import platform
import socket
import psutil
from datetime import datetime


def show_system_info():
    print("\n===== THUGSEC SYSTEM CHECK =====")

    print("Operating System:", platform.system())
    print("OS Version:", platform.release())
    print("Python Version:", platform.python_version())
    print("Hostname:", socket.gethostname())

    try:
        cpu = psutil.cpu_percent(interval=1)
        print("\nCPU Usage:", cpu, "%")
    except (PermissionError, OSError):
        cpu = None
        print("\nCPU Usage: Unavailable on this Android device")

    try:
        memory = psutil.virtual_memory()
        print("RAM Usage:", memory.percent, "%")
    except (PermissionError, OSError):
        memory = None
        print("RAM Usage: Unavailable")

    try:
        disk = psutil.disk_usage("/")
        print("Disk Usage:", disk.percent, "%")
    except (PermissionError, OSError):
        disk = None
        print("Disk Usage: Unavailable")

    with open("reports/system_info.txt", "w") as file:
        file.write("THUGSEC SYSTEM INFORMATION\n")
        file.write(f"Operating System: {platform.system()}\n")
        file.write(f"OS Version: {platform.release()}\n")
        file.write(f"Python Version: {platform.python_version()}\n")
        file.write(f"Hostname: {socket.gethostname()}\n")
        file.write(f"CPU Usage: {cpu if cpu is not None else 'Unavailable'}\n")
        file.write(f"RAM Usage: {memory.percent if memory else 'Unavailable'}\n")
        file.write(f"Disk Usage: {disk.percent if disk else 'Unavailable'}\n")
        file.write(f"Checked: {datetime.now()}\n")

    print("\nReport saved to reports/system_info.txt")


if __name__ == "__main__":
    show_system_info()
