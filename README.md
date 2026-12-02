# AI-Enhanced Incident Response Playbook Generator

A Flask web application that uses machine learning to classify security log events, generate incident response playbooks, and export them as PDF or Word documents. The dashboard supports live log monitoring, PCAP offline analysis, incident history, and severity metrics.

---

## Table of Contents

1. [Features](#features)
2. [Project Structure](#project-structure)
3. [Prerequisites](#prerequisites)
4. [Is requirements.txt Enough?](#is-requirementstxt-enough)
5. [Installation (Step by Step)](#installation-step-by-step)
6. [Running the Application](#running-the-application)
7. [Using the Dashboard](#using-the-dashboard)
8. [Configuration (Optional)](#configuration-optional)
9. [How It Works](#how-it-works)
10. [Troubleshooting](#troubleshooting)

---

## Features

- **AI incident classification** — Random Forest + TF-IDF model trained on `playbook.csv`
- **Auto-generated playbooks** — Phased response steps (Identification, Containment, Eradication, Recovery) with tools, timing, and AI notes
- **Live log monitoring** — Reads new lines from `logs/security.log` in real time
- **PCAP upload** — Offline packet capture analysis via Scapy (`.pcap` / `.pcapng`)
- **Export** — Download the latest incident playbook as PDF or Word (`.docx`)
- **Dashboard** — Incident history table, severity bar chart, and time-series chart (Chart.js)
- **Login protection** — Simple session-based authentication (demo credentials)

---

## Project Structure

```
AI-Enhanced Incident Response Playbook Generator code/
├── app.py              # Flask server, routes, export logic
├── model_loader.py     # Loads CSV, trains ML model at startup
├── simulator.py        # Log analysis, playbook generation
├── exporter.py         # Standalone export helpers (legacy)
├── requirements.txt    # Python dependencies
├── playbook.csv        # Training dataset (REQUIRED at runtime)
├── incidents.json      # Stored incident history (auto-created/updated)
├── logs/
│   └── security.log    # Sample log file for live monitoring
├── static/             # CSS, generated PDFs, assets
├── templates/
│   ├── index.html      # Main dashboard
│   └── login.html      # Login page
└── uploads/            # Uploaded PCAP files (auto-created)
```

---

## Prerequisites

| Requirement | Details |
|-------------|---------|
| **Python** | 3.8 or newer (tested on 3.13) |
| **pip** | Python package manager |
| **Internet** | Required once for `pip install`; dashboard charts load Chart.js from CDN |
| **Npcap** (Windows only, optional) | Needed for full PCAP packet capture features with Scapy |

---

## Is requirements.txt Enough?

**Yes — for Python packages.** All libraries imported in the code are listed in `requirements.txt`:

| Package | Used for |
|---------|----------|
| `flask` | Web server, routes, sessions |
| `pandas` | Loading `playbook.csv` |
| `scikit-learn` | TF-IDF vectorizer + Random Forest classifier |
| `numpy` | Dependency of pandas/scikit-learn |
| `python-docx` | Word (`.docx`) export |
| `reportlab` | PDF export |
| `scapy` | PCAP file analysis (optional at runtime) |

**You also need these files/folders (not installed via pip):**

| Item | Required? | Notes |
|------|-----------|-------|
| `playbook.csv` | **Yes** | Model training fails without it |
| `templates/` | **Yes** | HTML pages |
| `logs/security.log` | Optional | Created automatically; add log lines for monitoring demo |
| `static/alarm.wav` | Optional | Referenced in UI; alarm sound skipped if missing |

**Run the app from the project root folder** (where `app.py` and `playbook.csv` live). Starting from another directory will break CSV loading and template paths.

---

## Installation (Step by Step)

### Step 1 — Open a terminal

**Windows (PowerShell or Command Prompt):**

```powershell
cd "C:\Users\user\Desktop\codes NIK\vignan womens codes\updatedAI-Enhanced Incident Response Playbook Generator code\AI-Enhanced Incident Response Playbook Generator code"
```

Adjust the path if your project is in a different location.

### Step 2 — Create a virtual environment (recommended)

**Windows:**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run once:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

**macOS / Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install dependencies

```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4 — (Optional) Install Npcap for PCAP on Windows

1. Download [Npcap](https://npcap.com/#download) and install it.
2. Without Npcap, the app still runs; PCAP upload may analyze fewer packet types or return zero incidents if Scapy cannot read packets.

### Step 5 — Verify installation

```powershell
python -c "import flask, pandas, sklearn; from docx import Document; from reportlab.platypus import SimpleDocTemplate; print('Dependencies OK')"
```

Expected output: `Dependencies OK`

---

## Running the Application

### Step 1 — Activate the virtual environment (if not already active)

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 2 — Start the Flask server

```powershell
python app.py
```

**First startup note:** The ML model is trained when `model_loader.py` is imported. This can take **5–15 seconds** depending on your machine.

### Step 3 — Open the dashboard in a browser

```
http://127.0.0.1:8000
```

You will be redirected to the login page.

### Step 4 — Log in

| Field | Value |
|-------|-------|
| Username | `admin` |
| Password | `admin123` |

> These are demo credentials only. Do not use plain-text passwords in production.

### Step 5 — Stop the server

Press `Ctrl + C` in the terminal.

---

## Using the Dashboard

### Live log monitoring

1. Add or append lines to `logs/security.log`, for example:

   ```
   Suspicious login attempt from 10.0.0.5
   Malware detected on endpoint WIN-PC-01
   ```

2. Click **Start Monitoring** — the app polls `/simulate` every 4 seconds.
3. New log lines are classified; incidents appear in **Incident Details**, **Playbook**, and **Incident History**.
4. Click **Stop Monitoring** to pause.
5. Click **Reset** to clear the on-screen log view and re-read the log file from the beginning (stored incidents in `incidents.json` are kept).

### PCAP offline analysis

1. In **Upload PCAP for Offline Analysis**, choose a `.pcap` or `.pcapng` file.
2. Click **Upload & Analyze**.
3. Up to 500 packets are converted to log-like strings and analyzed.
4. Results appear in incident history and can be exported.

### Export playbooks

1. After at least one incident is detected, click **Download PDF** or **Download Word**.
2. Files are saved under `static/` with a timestamped name and sent to your browser as a download.

### Incident history and charts

- Click any row in **Incident History** to view that incident’s playbook.
- **Incident Metrics** charts update from all stored incidents (live logs + PCAP).

---

## Configuration (Optional)

Set these environment variables before running `python app.py`:

| Variable | Default | Purpose |
|----------|---------|---------|
| `APP_SECRET_KEY` | `change-me-in-production` | Flask session signing key |
| `LOG_FILE_PATH` | `logs/security.log` | Path to the monitored log file |
| `PCAP_UPLOAD_FOLDER` | `uploads` | Folder for uploaded PCAP files |

**Windows PowerShell example:**

```powershell
$env:APP_SECRET_KEY = "your-secret-key-here"
$env:LOG_FILE_PATH = "logs/security.log"
python app.py
```

---

## How It Works

```mermaid
flowchart LR
    A[Log line or PCAP packet] --> B[TF-IDF vectorizer]
    B --> C[Random Forest classifier]
    C --> D[Incident type + confidence]
    D --> E[Playbook template]
    E --> F[Dashboard + PDF/Word export]
```

1. **`model_loader.py`** reads `playbook.csv`, builds text features, and trains a Random Forest on incident types.
2. **`simulator.py`** runs `analyze_log_text()` on each log line or PCAP summary.
3. **`app.py`** serves the web UI, persists incidents to `incidents.json`, and handles exports.

Supported incident types include: Malware, Phishing, Data Breach, DDoS, Ransomware, and others present in the training data.

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `FileNotFoundError: playbook.csv` | Run `python app.py` from the project root folder |
| `ModuleNotFoundError: flask` (or other package) | Activate venv and run `pip install -r requirements.txt` |
| Port 8000 already in use | Close the other process or change `port=8000` in `app.py` |
| Monitoring shows no new incidents | Add new lines to `logs/security.log`, click **Reset**, then **Start Monitoring** |
| PCAP upload creates 0 incidents | Install Npcap (Windows) or verify the file is a valid `.pcap` / `.pcapng` |
| Charts not showing | Check internet connection (Chart.js loads from CDN) |
| Slow first load | Normal — ML model trains on startup |
| Login fails | Use username `admin` and password `admin123` |

---

## Demo Credentials (Development Only)

```
Username: admin
Password: admin123
```

Replace the in-memory user store in `app.py` with a proper authentication system before deploying to production.

---

## License

Academic / project use — update this section if you add a formal license.
