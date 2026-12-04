import socket
import argparse
import csv
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor


def scan_port(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "Unknown"

            return port, "OPEN", service

    except ConnectionRefusedError:
        return port, "CLOSED", "Unknown"

    except (TimeoutError, OSError):
        return port, "UNKNOWN", "Unknown"


def main():
    parser = argparse.ArgumentParser(
        description="ThugScanner v3.1 - Authorized network port scanner"
    )

    parser.add_argument("target")
    parser.add_argument("--start", type=int, default=1)
    parser.add_argument("--end", type=int, default=1024)
    parser.add_argument("--workers", type=int, default=10)

    args = parser.parse_args()

    try:
        target_ip = ipaddress.IPv4Address(args.target)
    except ipaddress.AddressValueError:
        parser.error("Target must be a valid IPv4 address")

    if not (
        target_ip.is_private
        or target_ip.is_loopback
        or target_ip.is_link_local
    ):
        parser.error("Only private, loopback, or link-local IPv4 targets are allowed")

    if not 1 <= args.start <= args.end <= 65535:
        parser.error("Invalid port range")

    if args.end - args.start + 1 > 1024:
        parser.error("Maximum 1024 ports per scan")

    if not 1 <= args.workers <= 20:
        parser.error("Workers must be between 1 and 20")

    target = str(target_ip)

    print("=" * 45)
    print("       THUGSCANNER v3.1")
    print("=" * 45)
    print("Target:", target)
    print("Port range:", args.start, "-", args.end)
    print("Workers:", args.workers)
    print("-" * 45)

    results = []

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        jobs = (
            executor.submit(scan_port, target, port)
            for port in range(args.start, args.end + 1)
        )

        for job in jobs:
            result = job.result()
            results.append(result)

            port, status, service = result

            if status == "OPEN":
                print(f"[+] {port} OPEN | {service}")

    filename = (
        "scan_report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".csv"
    )

    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Port", "Status", "Service"])
        writer.writerows(results)

    opened = sum(1 for r in results if r[1] == "OPEN")
    closed = sum(1 for r in results if r[1] == "CLOSED")
    unknown = sum(1 for r in results if r[1] == "UNKNOWN")

    print("-" * 45)
    print("SCAN SUMMARY")
    print("Open:", opened)
    print("Closed:", closed)
    print("Unknown:", unknown)
    print("Report saved:", filename)
    print("Scan completed.")


if __name__ == "__main__":
    main()
