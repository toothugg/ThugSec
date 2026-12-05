
from flask import Flask, render_template, jsonify, request
from pathlib import Path
from datetime import datetime
import platform
import socket
import psutil
import sys
import ipaddress
import subprocess
import csv
import io
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from werkzeug.utils import secure_filename
from flask import send_file

from tools.password_checker import evaluate_password
app = Flask(__name__)
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'self'"
    )
    return response
@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "error": "File exceeds the 10 MB upload limit."
    }), 413
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
BASE_DIR = Path(__file__).resolve().parent
TOOLS_DIR = BASE_DIR / "tools"
REPORTS_DIR = BASE_DIR / "reports"
ENCRYPTION_DIR = BASE_DIR.parent / "ThugSecEncryption"
sys.path.insert(0, str(ENCRYPTION_DIR))

from encryptor import encrypt_data, decrypt_data
from hybrid_tools import hybrid_encrypt_data, hybrid_decrypt_data
from password_tools import hash_password, verify_password
RSA_PUBLIC_KEY = ENCRYPTION_DIR / "keys" / "public.pem"
RSA_PRIVATE_KEY = ENCRYPTION_DIR / "keys" / "private.pem"
TOOLS = {
    "Port Scanner": "scanner.py",
    "Password Checker": "password_checker.py",
    "File Integrity Monitor": "file_monitor.py",
    "Log Analyzer": "log_analyzer.py",
    "Security Dashboard": "dashboard.py",
    "System Information": "system_info.py",
    "Network Diagnostics": "network_info.py",
    "Security Monitor": "security_monitor.py",
}


@app.route("/")
def dashboard():
    tool_status = []

    for name, filename in TOOLS.items():
        path = TOOLS_DIR / filename

        tool_status.append({
            "name": name,
            "status": "READY" if path.is_file() else "MISSING",
            "command": f"python tools/{filename}"
        })

    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(BASE_DIR))

    try:
        cpu = psutil.cpu_percent(interval=None)
    except (PermissionError, OSError):
        cpu = None

    system_info = {
        "operating_system": platform.system(),
        "os_version": platform.release(),
        "python_version": sys.version.split()[0],
        "hostname": socket.gethostname(),
        "cpu_usage": cpu,
        "ram_usage": memory.percent,
        "disk_usage": disk.percent,
    }

    return render_template(
        "index.html",
        tools=tool_status,
        system=system_info
    )


@app.route("/api/metrics")
def live_metrics():
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(BASE_DIR))

    try:
        network = psutil.net_io_counters()
        sent = round(network.bytes_sent / (1024 ** 2), 2)
        received = round(network.bytes_recv / (1024 ** 2), 2)
        network_status = "Available"
    except (PermissionError, OSError):
        sent = None
        received = None
        network_status = "Restricted by Android"

    try:
        cpu = psutil.cpu_percent(interval=None)
    except (PermissionError, OSError):
        cpu = None

    return jsonify({
        "cpu_usage": cpu,
        "ram_usage": memory.percent,
        "disk_usage": disk.percent,
        "network_sent_mb": sent,
        "network_received_mb": received,
        "network_status": network_status,
        "timestamp": datetime.now().strftime("%H:%M:%S")
    })


@app.route("/api/scan", methods=["POST"])
def run_port_scan():

    origin = request.headers.get("Origin")
    if origin and origin != "http://127.0.0.1:5000":
        return jsonify({"error": "Request origin not allowed"}), 403

    data = request.get_json(silent=True) or {}

    target = str(data.get("target", "")).strip()

    try:
        target_ip = ipaddress.IPv4Address(target)
    except ValueError:
        return jsonify({
            "error": "Enter a valid IPv4 address."
        }), 400

    if not (
        target_ip.is_private
        or target_ip.is_loopback
        or target_ip.is_link_local
    ):
        return jsonify({
            "error": "Only local or private IPv4 addresses are allowed."
        }), 400

    try:
        start = int(data.get("start", 1))
        end = int(data.get("end", 100))
    except (TypeError, ValueError):
        return jsonify({"error": "Ports must be numbers."}), 400

    if not 1 <= start <= end <= 65535:
        return jsonify({"error": "Invalid port range."}), 400

    if end - start + 1 > 100:
        return jsonify({
            "error": "Maximum 100 ports per scan."
        }), 400

    scanner = TOOLS_DIR / "scanner.py"

    if not scanner.is_file():
        return jsonify({"error": "Scanner file not found."}), 404

    REPORTS_DIR.mkdir(exist_ok=True)

    command = [
        sys.executable,
        str(scanner),
        str(target_ip),
        "--start", str(start),
        "--end", str(end),
        "--workers", "10"
    ]

    try:
        result = subprocess.run(
            command,
            cwd=str(REPORTS_DIR),
            capture_output=True,
            text=True,
            timeout=30
        )

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Scan timed out."}), 504

    except OSError as error:
        return jsonify({"error": str(error)}), 500

    report = None

    for line in result.stdout.splitlines():
        if line.startswith("Report saved:"):
            report = line.split(":", 1)[1].strip()

    return jsonify({
        "success": result.returncode == 0,
        "output": result.stdout,
        "error": result.stderr,
        "report": report
    }), 200 if result.returncode == 0 else 500

@app.route("/api/scan-history")
def scan_history():

    REPORTS_DIR.mkdir(exist_ok=True)

    history = []

    files = sorted(
        REPORTS_DIR.glob("scan_report_*.csv"),
        key=lambda file: file.stat().st_mtime,
        reverse=True
    )

    for file in files[:20]:

        try:
            with file.open(
                "r",
                newline="",
                encoding="utf-8"
            ) as csvfile:

                reader = csv.DictReader(csvfile)
                rows = list(reader)

            opened = sum(
                1 for row in rows
                if row.get("Status") == "OPEN"
            )

            closed = sum(
                1 for row in rows
                if row.get("Status") == "CLOSED"
            )

            unknown = sum(
                1 for row in rows
                if row.get("Status") == "UNKNOWN"
            )

            history.append({
                "filename": file.name,
                "date": datetime.fromtimestamp(
                    file.stat().st_mtime
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "total": len(rows),
                "open": opened,
                "closed": closed,
                "unknown": unknown,
                "ports": rows
            })

        except (OSError, csv.Error):
            continue

    return jsonify(history)

@app.route("/api/run-tool", methods=["POST"])
def run_tool():

    data = request.get_json(silent=True) or {}
    tool_name = data.get("tool")

    allowed_tools = {
        "System Information": "system_info.py",
        "Network Diagnostics": "network_info.py",
        "Security Monitor": "security_monitor.py",
        "Security Dashboard": "dashboard.py"
    }

    if tool_name not in allowed_tools:
        return jsonify({
            "error": "Tool not allowed or requires interactive input."
        }), 400

    script = TOOLS_DIR / allowed_tools[tool_name]

    if not script.is_file():
        return jsonify({"error": "Tool file not found."}), 404

    try:
        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            timeout=20
        )

        return jsonify({
            "success": result.returncode == 0,
            "output": result.stdout,
            "error": result.stderr
        }), 200 if result.returncode == 0 else 500

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Tool execution timed out."}), 504

    except OSError as error:
        return jsonify({"error": str(error)}), 500

@app.route("/api/check-password", methods=["POST"])
def check_password_api():

    data = request.get_json(silent=True) or {}
    password = data.get("password")

    if not isinstance(password, str) or not password:
        return jsonify({
            "success": False,
            "error": "Please enter a password."
        }), 400

    if len(password) > 1024:
        return jsonify({
            "success": False,
            "error": "Password is too long."
        }), 400

    result = evaluate_password(password)

    return jsonify(result)
@app.route("/api/hash-password", methods=["POST"])
def hash_password_api():
    data = request.get_json(silent=True) or {}
    password = data.get("password")

    if not isinstance(password, str) or not password or len(password) > 1024:
        return jsonify({"error": "Enter a valid password."}), 400

    try:
        hashed = hash_password(password)
        return jsonify({"success": True, "hash": hashed})
    except Exception:
        return jsonify({"error": "Password hashing failed."}), 500


@app.route("/api/verify-hash", methods=["POST"])
def verify_hash_api():
    data = request.get_json(silent=True) or {}
    password = data.get("password")
    stored_hash = data.get("hash")

    if not isinstance(password, str) or not password or len(password) > 1024:
        return jsonify({"error": "Enter a valid password."}), 400

    if not isinstance(stored_hash, str) or len(stored_hash) > 256:
        return jsonify({"error": "Enter a valid password hash."}), 400

    verified = verify_password(password, stored_hash)

    return jsonify({"success": True, "verified": verified})
@app.route("/api/encrypt", methods=["POST"])
def encrypt_api():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Select a file."}), 400

    if not password or len(password) > 1024:
        return jsonify({"error": "Enter a valid password."}), 400

    filename = secure_filename(uploaded.filename)
    if not filename:
        return jsonify({"error": "Invalid filename."}), 400

    try:
        data = uploaded.read()

        if not data:
            return jsonify({"error": "Empty files cannot be encrypted."}), 400

        encrypted = encrypt_data(data, password)

        return send_file(
            io.BytesIO(encrypted),
            as_attachment=True,
            download_name=filename + ".enc",
            mimetype="application/octet-stream"
        )

    except Exception:
        return jsonify({"error": "Encryption failed."}), 400


@app.route("/api/decrypt", methods=["POST"])
def decrypt_api():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Select an encrypted file."}), 400

    if not password or len(password) > 1024:
        return jsonify({"error": "Enter a valid password."}), 400

    try:
        data = uploaded.read()

        if not data:
            return jsonify({"error": "Empty files cannot be decrypted."}), 400

        decrypted = decrypt_data(data, password)

        filename = secure_filename(uploaded.filename)
        if filename.endswith(".enc"):
            filename = filename[:-4]
        else:
            filename = "decrypted_" + filename

        return send_file(
            io.BytesIO(decrypted),
            as_attachment=True,
            download_name=filename,
            mimetype="application/octet-stream"
        )

    except Exception:
        return jsonify({"error": "Decryption failed. Check password or file integrity."}), 400
@app.route("/api/rsa/encrypt", methods=["POST"])
def rsa_encrypt_api():
    message = request.form.get("message", "")

    if not message.strip():
        return jsonify({"error": "Enter a message."}), 400

    try:
        public_key = serialization.load_pem_public_key(
            RSA_PUBLIC_KEY.read_bytes()
        )

        if not isinstance(public_key, rsa.RSAPublicKey):
            return jsonify({"error": "Invalid RSA public key."}), 400

        data = message.encode("utf-8")
        max_length = public_key.key_size // 8 - 2 * 32 - 2

        if len(data) > max_length:
            return jsonify({"error": f"Message exceeds {max_length} bytes."}), 400

        ciphertext = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return jsonify({"ciphertext": base64.b64encode(ciphertext).decode()})

    except Exception:
        return jsonify({"error": "RSA encryption failed."}), 400


@app.route("/api/rsa/decrypt", methods=["POST"])
def rsa_decrypt_api():
    ciphertext = request.form.get("ciphertext", "")
    password = request.form.get("password", "")

    if not ciphertext or not password:
        return jsonify({"error": "Ciphertext and private key password are required."}), 400

    try:
        encrypted = base64.b64decode(ciphertext, validate=True)

        private_key = serialization.load_pem_private_key(
            RSA_PRIVATE_KEY.read_bytes(),
            password=password.encode()
        )

        if not isinstance(private_key, rsa.RSAPrivateKey):
            return jsonify({"error": "Invalid RSA private key."}), 400

        plaintext = private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return jsonify({"message": plaintext.decode("utf-8")})

    except Exception:
        return jsonify({"error": "RSA decryption failed. Check ciphertext or password."}), 400
@app.route("/api/hybrid/encrypt", methods=["POST"])
def hybrid_encrypt_api():
    uploaded = request.files.get("file")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Select a file."}), 400

    try:
        data = uploaded.read()

        if not data:
            return jsonify({"error": "Empty files cannot be encrypted."}), 400

        encrypted = hybrid_encrypt_data(data)

        filename = secure_filename(uploaded.filename)

        return send_file(
            io.BytesIO(encrypted),
            as_attachment=True,
            download_name=filename + ".thugsec",
            mimetype="application/octet-stream"
        )

    except Exception:
        return jsonify({"error": "Hybrid encryption failed."}), 400


@app.route("/api/hybrid/decrypt", methods=["POST"])
def hybrid_decrypt_api():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Select an encrypted file."}), 400

    if not password or len(password) > 1024:
        return jsonify({"error": "Enter a valid private key password."}), 400

    try:
        data = uploaded.read()

        if not data:
            return jsonify({"error": "Empty files cannot be decrypted."}), 400

        decrypted = hybrid_decrypt_data(data, password)

        filename = secure_filename(uploaded.filename)
        if filename.endswith(".thugsec"):
            filename = filename[:-8]
        else:
            filename = "decrypted_" + filename

        return send_file(
            io.BytesIO(decrypted),
            as_attachment=True,
            download_name=filename,
            mimetype="application/octet-stream"
        )

    except Exception:
        return jsonify({"error": "Hybrid decryption failed. Check your key, password or file."}), 400
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

