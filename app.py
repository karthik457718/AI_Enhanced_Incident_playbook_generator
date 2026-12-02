from flask import (
    Flask,
    render_template,
    jsonify,
    send_file,
    request,
    redirect,
    url_for,
    session,
)
from werkzeug.utils import secure_filename
from simulator import analyze_log_text
from auth_db import (
    init_auth_db,
    verify_user_password,
    create_and_send_otp,
    verify_otp_and_authenticate,
)

from docx import Document
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

import os
import json
from datetime import datetime, timedelta

app = Flask(__name__)

# Session security configuration
app.secret_key = os.environ.get("APP_SECRET_KEY", "airs-secops-dev-secret-change-in-prod")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# Initialize SQLite user & OTP tables on startup
init_auth_db()


def login_required(view_func):
    """
    Enforce authenticated session.
    API/JSON routes return 401; page routes redirect cleanly to /login.
    """
    from functools import wraps

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session or "user" not in session:
            if request.path.startswith("/api/") or request.path in (
                "/simulate",
                "/monitor/start",
                "/monitor/stop",
                "/monitor/reset",
                "/monitor/status",
            ):
                return jsonify({"error": "Authentication required", "redirect": url_for("login")}), 401
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


# ==================================================
# Incident storage (persists beyond a single request)
# ==================================================
INCIDENTS_FILE = "incidents.json"
_INCIDENTS_CACHE = []
_LAST_INCIDENT = None


def load_incidents():
    global _INCIDENTS_CACHE
    if _INCIDENTS_CACHE:
        return _INCIDENTS_CACHE
    if os.path.exists(INCIDENTS_FILE):
        try:
            with open(INCIDENTS_FILE, "r", encoding="utf-8") as f:
                _INCIDENTS_CACHE = json.load(f)
        except Exception:
            _INCIDENTS_CACHE = []
    else:
        _INCIDENTS_CACHE = []
    return _INCIDENTS_CACHE


def save_incident(incident):
    """
    Append an incident to disk and cache.
    """
    global _INCIDENTS_CACHE, _LAST_INCIDENT
    incidents = load_incidents()
    incidents.append(incident)
    _LAST_INCIDENT = incident
    try:
        with open(INCIDENTS_FILE, "w", encoding="utf-8") as f:
            json.dump(incidents, f, indent=2)
    except Exception:
        # If disk write fails, we still keep it in memory
        pass


def get_last_incident():
    global _LAST_INCIDENT
    if _LAST_INCIDENT is not None:
        return _LAST_INCIDENT
    incidents = load_incidents()
    if incidents:
        _LAST_INCIDENT = incidents[-1]
        return _LAST_INCIDENT
    return None


# ==================================================
# Helper → create unique filename
# ==================================================
def unique_name(ext):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"playbook_{ts}.{ext}"


# ==================================================
# Save Word (.docx)
# ==================================================
def save_word(text):

    filename = unique_name("docx")
    filepath = os.path.join("static", filename)

    doc = Document()

    doc.add_heading(
        "AI Generated Incident Response Playbook",
        level=1
    )

    # split lines nicely
    for line in text.split("\n"):
        doc.add_paragraph(line)

    doc.save(filepath)

    return filepath


# ==================================================
# Save PDF
# ==================================================
def save_pdf(text):

    filename = unique_name("pdf")
    filepath = os.path.join("static", filename)

    doc = SimpleDocTemplate(filepath)
    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "AI Generated Incident Response Playbook",
            styles["Heading1"]
        )
    )

    elements.append(Spacer(1, 20))

    for line in text.split("\n"):
        elements.append(
            Paragraph(line, styles["BodyText"])
        )
        elements.append(Spacer(1, 8))

    doc.build(elements)

    return filepath


# ==================================================
# PCAP Upload & Scapy Deep Packet Inspection
# ==================================================
UPLOAD_FOLDER = os.environ.get("PCAP_UPLOAD_FOLDER", "uploads")


def _describe_pcap_packet(idx: int, pkt) -> str:
    """
    Extract real protocol, port, flag, and payload heuristics from a Scapy
    packet so the two-stage ML classifier can distinguish normal traffic
    from suspicious attack patterns.
    """
    summary = pkt.summary()
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.dns import DNS
    except Exception:
        return f"PCAP packet #{idx}: {summary}"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        flags = str(tcp.flags)
        dport = int(tcp.dport)
        sport = int(tcp.sport)

        # Suspicious TCP heuristics
        if flags == "S" and dport in (80, 443, 8080, 53):
            return (
                f"PCAP #{idx} ({summary}) - NetFlow Alert SYN Flood targeting Port {dport} "
                f"TCP SYN flood availability ddos volumetric_attack"
            )
        if dport in (22, 3389, 21) and flags in ("S", "SA", "PA"):
            return (
                f"PCAP #{idx} ({summary}) - Fail2Ban Alert SSH RDP Port {dport} "
                f"brute_force dictionary attack login probe"
            )
        if dport == 4444 or sport == 4444:
            return (
                f"PCAP #{idx} ({summary}) - Suricata Alert Unauthorized Outbound TCP Port 4444 "
                f"c2 reverse_shell beaconing"
            )
        if flags in ("F", "N", "") or (flags == "S" and dport not in (80, 443, 22, 25, 53, 587, 993)):
            return (
                f"PCAP #{idx} ({summary}) - Anomalous TCP flags={flags} port={dport} "
                f"port_scan reconnaissance"
            )
        if dport in (80, 443, 8080) or sport in (80, 443, 8080):
            return (
                f"PCAP #{idx} ({summary}) - Normal HTTP HTTPS web session traffic "
                f"routine benign standard_operations"
            )

    if pkt.haslayer(DNS):
        return (
            f"PCAP #{idx} ({summary}) - Routine DNS query cache refresh cycle "
            f"normal benign standard_operations"
        )

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        if int(udp.dport) in (123, 67, 68, 5353) or int(udp.sport) in (123, 67, 68, 5353):
            return (
                f"PCAP #{idx} ({summary}) - Normal NTP DHCP network heartbeat "
                f"routine benign standard_operations"
            )
        if int(udp.dport) in (443, 80):
            return (
                f"PCAP #{idx} ({summary}) - Normal QUIC HTTPS web session traffic "
                f"routine benign standard_operations"
            )

    if pkt.haslayer(ICMP):
        return (
            f"PCAP #{idx} ({summary}) - Network uptime monitor ICMP heartbeat "
            f"normal routine health_check"
        )

    return f"PCAP #{idx} ({summary}) - Routine network traffic baseline normal benign"


def analyze_pcap_file(path: str) -> int:
    """
    Offline analysis of an uploaded PCAP:
    - Reads packets via Scapy
    - Extracts protocol/port/flag features
    - Feeds each through the two-stage AI classifier
    - Stores resulting incidents for dashboard / exports

    Returns: number of packets analyzed.
    """
    try:
        from scapy.all import rdpcap
    except Exception:
        return 0

    if not os.path.exists(path):
        return 0

    packets = rdpcap(path)
    incidents_created = 0
    max_packets = 200

    for idx, pkt in enumerate(packets[:max_packets], start=1):
        log_text = _describe_pcap_packet(idx, pkt)
        result = analyze_log_text(log_text)
        result["source"] = "pcap"
        save_incident(result)
        incidents_created += 1

    return incidents_created


# ==================================================
# Auth routes (Password + Email OTP + SQLite)
# ==================================================
def _set_user_session(user_dict):
    session.clear()
    session.permanent = True
    session["user_id"] = user_dict["id"]
    session["user"] = user_dict["email"]
    session["user_name"] = user_dict["full_name"]
    session["user_role"] = user_dict.get("role", "analyst")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session and "user" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user, err = verify_user_password(email, password)
        if user:
            _set_user_session(user)
            next_url = request.args.get("next") or url_for("dashboard")
            return redirect(next_url)
        return render_template(
            "login.html",
            error=err or "Invalid credentials.",
            mode="signin",
            logged_out=False,
        )

    return render_template(
        "login.html",
        error=request.args.get("error"),
        mode=request.args.get("mode", "signin"),
        logged_out=request.args.get("logged_out") == "1",
    )


@app.route("/auth/signin-password", methods=["POST"])
def auth_signin_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    user, err = verify_user_password(email, password)
    if not user:
        return jsonify({"ok": False, "error": err}), 401
    _set_user_session(user)
    return jsonify({"ok": True, "redirect": url_for("dashboard")})


@app.route("/auth/send-otp", methods=["POST"])
def auth_send_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    purpose = (data.get("purpose") or "signin").strip().lower()
    full_name = (data.get("full_name") or "").strip()
    password = data.get("password") or ""

    res = create_and_send_otp(
        email=email,
        purpose=purpose,
        full_name=full_name,
        password=password,
    )
    status_code = 200 if res.get("ok") else 400
    return jsonify(res), status_code


@app.route("/auth/verify-otp", methods=["POST"])
def auth_verify_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    otp_code = (data.get("otp") or "").strip()
    purpose = (data.get("purpose") or "signin").strip().lower()

    user, err = verify_otp_and_authenticate(email=email, otp_code=otp_code, purpose=purpose)
    if not user:
        return jsonify({"ok": False, "error": err}), 400

    _set_user_session(user)
    return jsonify({"ok": True, "redirect": url_for("dashboard")})


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login", logged_out="1"))


# ==================================================
# Routes
# ==================================================

@app.route("/")
def landing():
    """
    Public editorial landing page introducing AIRS, its architecture,
    ML pipeline, NIST SP 800-61 framework, and platform capabilities.
    """
    is_authenticated = "user_id" in session and "user" in session
    return render_template(
        "landing.html",
        is_authenticated=is_authenticated,
        user_name=session.get("user_name"),
    )


@app.route("/dashboard")
@login_required
def dashboard():
    """
    Full Bento-style Cyber Security Investigation & Incident Playbook Operations Center.
    """
    return render_template(
        "index.html",
        user_email=session.get("user"),
        user_name=session.get("user_name", "Operator"),
    )


@app.route("/console")
@app.route("/app")
def console_redirect():
    return redirect(url_for("dashboard"))


@app.route("/index")
def index_redirect():
    return redirect(url_for("dashboard"))


@app.route("/upload/pcap", methods=["POST"])
@login_required
def upload_pcap():
    """
    Handle PCAP file uploads, run offline Scapy DPI analysis, and keep
    incidents available in the dashboard / exports.
    """
    file = request.files.get("pcap")
    if not file or file.filename == "":
        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename)
    if not filename.lower().endswith(".pcap") and not filename.lower().endswith(".pcapng"):
        return redirect(url_for("dashboard"))

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    save_path = os.path.join(UPLOAD_FOLDER, filename)
    file.save(save_path)

    analyze_pcap_file(save_path)

    return redirect(url_for("dashboard"))


@app.route("/api/incidents")
@login_required
def api_incidents():
    """
    Return all stored incidents for dashboard history.
    """
    return jsonify(load_incidents())


@app.route("/api/incidents/clear", methods=["POST"])
@login_required
def api_incidents_clear():
    """
    Clear stored incident history for a fresh PCAP analysis session.
    """
    global _INCIDENTS_CACHE, _LAST_INCIDENT
    _INCIDENTS_CACHE = []
    _LAST_INCIDENT = None
    try:
        with open(INCIDENTS_FILE, "w", encoding="utf-8") as f:
            json.dump([], f)
    except Exception:
        pass
    return jsonify({"cleared": True})


# ==================================================
# Download PDF
# ==================================================
@app.route("/download/pdf")
@login_required
def download_pdf():
    """
    Export the most recent incident playbook as PDF.
    """
    incident = get_last_incident()
    if not incident:
        return jsonify({"error": "No incident available for export"}), 400

    filepath = save_pdf(incident["playbook_text"])

    return send_file(filepath, as_attachment=True)


# ==================================================
# Download Word
# ==================================================
@app.route("/download/word")
@login_required
def download_word():
    """
    Export the most recent incident playbook as Word document.
    """
    incident = get_last_incident()
    if not incident:
        return jsonify({"error": "No incident available for export"}), 400

    filepath = save_word(incident["playbook_text"])

    return send_file(filepath, as_attachment=True)


# ==================================================
# Run Server
# ==================================================
if __name__ == "__main__":
    os.makedirs("static", exist_ok=True)
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    app.run(
        host="127.0.0.1",
        port=8000,
        debug=True,
        use_reloader=False
    )
