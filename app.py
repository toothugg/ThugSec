
from flask import Flask, render_template
from pathlib import Path
import platform
import socket
import psutil
import sys

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
TOOLS_DIR = BASE_DIR / "tools"

TOOLS = {
    "Port Scanner": "scanner.py",
    "Password Checker": "password_checker.py",
    "File Integrity Monitor": "file_monitor.py",
    "Log Analyzer": "log_analyzer.py",
    "System Information": "system_info.py",
}


@app.route("/")
def dashboard():
    tool_status = []

    for name, filename in TOOLS.items():
        path = TOOLS_DIR / filename

        tool_status.append({
            "name": name,
            "status": "READY" if path.is_file() else "MISSING"
        })

    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(BASE_DIR))

    system_info = {
        "operating_system": platform.system(),
        "os_version": platform.release(),
        "python_version": sys.version.split()[0],
        "hostname": socket.gethostname(),
        "ram_usage": memory.percent,
        "disk_usage": disk.percent,
    }

    return render_template(
        "index.html",
        tools=tool_status,
        system=system_info
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

