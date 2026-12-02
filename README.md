# AI-Enhanced Incident Response Playbook Generator

A full-stack Flask web application that uses a **two-stage Machine Learning pipeline** and **Scapy Deep Packet Inspection (DPI)** to classify network traffic, filter out benign baseline activity, and automatically generate **NIST SP 800-61 Rev. 2** incident response playbooks with one-click **PDF** and **Word (`.docx`)** export.

---

## Key Features

- **Two-Stage ML Classification (`model_loader.py`):**
  - **Stage 1 (Binary Filter):** `TF-IDF` + `100-tree Random Forest` trained on 10,000 records (`Attack` vs. `Normal`) to clear routine traffic and prevent false-positive alert fatigue.
  - **Stage 2 (19-Class Threat Classifier):** Identifies the exact attack category across 19 cyber threat classes (e.g., *DDoS Attack*, *Ransomware*, *Phishing*, *Brute Force*, *Command & Control*, *SQL Injection*, *Zero-Day Exploit*), maps it to **MITRE ATT&CK** tactics, and assigns severity.
- **Offline PCAP Analysis (`app.py`):** Upload `.pcap` or `.pcapng` packet captures (sample captures included in `uploads/`) for Scapy protocol, port, and TCP flag dissection.
- **Automated NIST SP 800-61 Playbooks (`simulator.py`):** Generates phased checklists (*Identification*, *Containment*, *Eradication*, *Recovery*) with recommended tools, estimated response times, and interactive progress tracking.
- **PDF & Word Export:** Download audit-ready playbooks directly from the Operations Console.
- **Operator Authentication (`auth_db.py`):** SQLite-backed account system (`users.db`) supporting password sign-in and 6-digit Email OTP verification (via Resend, Brevo, or SMTP).
- **3-Tab Operations Console (`templates/index.html`):**
  - `01 Capture & Diagnosis`: Drag-and-drop PCAP upload, syntax-highlighted packet telemetry, two-stage pipeline breakdown, and live session counters.
  - `02 Playbook & Ledger`: Interactive NIST remediation checklist, filterable/searchable packet audit ledger with expandable telemetry rows, and PDF/Word export.
  - `03 Analytics & Guide`: Chart.js severity volume & detection cadence charts, plus an interactive threat quick-reference guide.

---

## Project Structure

```text
AI_Enhanced_Incident_playbook_generator/
├── app.py                  # Flask server, PCAP upload & Scapy DPI, PDF/Word export
├── model_loader.py         # Startup loader & two-stage TF-IDF + Random Forest trainer
├── simulator.py            # Two-stage inference, MITRE mapping & NIST playbook generator
├── auth_db.py              # SQLite user store & Email OTP authentication
├── generate_dataset.py     # Generates 10k augmented dataset (playbook_10k.csv)
├── train_and_evaluate.py   # Benchmarks RF, Naive Bayes & Logistic Regression
├── playbook.csv            # Base 173-record cybersecurity dataset
├── playbook_10k.csv        # Augmented 10,000-record dataset (Normal + 19 Attacks)
├── requirements.txt        # Python dependencies
├── .env.example            # Optional Email OTP provider configuration template
├── templates/
│   ├── landing.html        # Public overview & interactive scenario demo
│   ├── login.html          # Operator sign-in & account creation (Password / Email OTP)
│   └── index.html          # 3-tab cyber investigation operations console
├── static/                 # Static assets (alert audio, generated exports)
└── uploads/                # Sample .pcap files for testing
```

---

## Prerequisites

- **Python 3.10+** (tested on Python 3.13)
- **Git**
- **pip** (Python package manager)

---

## Run Locally (Step by Step)

### 1. Clone the repository

```bash
git clone https://github.com/karthik457718/AI_Enhanced_Incident_playbook_generator.git
cd AI_Enhanced_Incident_playbook_generator
```

### 2. Create and activate a virtual environment

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. (Optional) Configure Email OTP

If you want real Email OTP delivery during account sign-up/sign-in, copy `.env.example` to `.env` and add your API key for **one** provider (Resend, Brevo, or SMTP):

```bash
cp .env.example .env
```

> **Note:** On Windows, use `copy .env.example .env`. If you skip Email OTP setup, check the terminal/console logs or configure one provider in `.env` to verify your account.

### 5. Start the application

```bash
python app.py
```

On startup, `model_loader.py` trains both ML stages automatically (takes a few seconds):
```text
[Stage 1] Binary classifier trained: 10000 samples, classes=['Attack', 'Normal']
[Stage 2] Attack classifier trained: 7207 samples, 19 attack classes
 * Running on http://127.0.0.1:8000
```

### 6. Open in your browser

Visit: **http://127.0.0.1:8000**

1. Explore the landing page and interactive scenario preview.
2. Click **Create Account** (or **Sign In**) to access the Operations Console (`/dashboard`).
3. Upload one of the sample captures in `uploads/` (e.g., `uploads/sample1.pcap`) under **01 Capture & Diagnosis** to classify packets, inspect the NIST playbook, and export PDF/Word reports.

---

## Optional: Run Model Benchmarking

To re-run the comparative benchmark across Random Forest, Multinomial Naive Bayes, and Logistic Regression and regenerate `model_metrics.json` and confusion matrix images:

```bash
python train_and_evaluate.py
```
