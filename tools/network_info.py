
import socket
import platform
from pathlib import Path
from datetime import datetime

import psutil

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"


def get_local_ip():
    connection = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    try:
        connection.connect(("1.1.1.1", 80))
        return connection.getsockname()[0]
    except OSError:
        return "Unavailable"
    finally:
        connection.close()


def check_internet():
    try:
        connection = socket.create_connection(
            ("example.com", 443),
            timeout=3
        )
        connection.close()
        return "CONNECTED"
    except OSError:
        return "NOT CONNECTED"


def get_interfaces():
    interfaces = []

    for interface, addresses in psutil.net_if_addrs().items():
        for address in addresses:
            if address.family == socket.AF_INET:
                interfaces.append(
                    f"{interface}: {address.address}"
                )

    return interfaces


def show_network_info():
    REPORT_DIR.mkdir(exist_ok=True)

    hostname = socket.gethostname()
    local_ip = get_local_ip()
    internet = check_internet()
    interfaces = get_interfaces()

    report = [
        "THUGSEC NETWORK DIAGNOSTICS",
        "=" * 35,
        f"Hostname: {hostname}",
        f"Operating System: {platform.system()}",
        f"Local IP: {local_ip}",
        f"Internet: {internet}",
        "",
        "NETWORK INTERFACES",
        "-" * 35,
    ]

    if interfaces:
        report.extend(interfaces)
    else:
        report.append("No IPv4 interfaces found.")

    report.append("")
    report.append(f"Checked: {datetime.now()}")

    output = "\n".join(report)

    print("\n" + output)

    report_file = REPORT_DIR / "network_info.txt"
    report_file.write_text(output + "\n", encoding="utf-8")

    print(f"\nReport saved to: {report_file}")


if __name__ == "__main__":
    show_network_info()

