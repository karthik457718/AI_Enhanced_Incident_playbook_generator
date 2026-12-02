import random
from datetime import datetime, timedelta
from model_loader import (
    df, vectorizer, model,
    binary_vectorizer, binary_model, has_normal_class,
)


# =========================================================
# Attack Types (all 19 categories)
# =========================================================
ATTACK_TYPES = [
    "Malware Infection", "Phishing", "Data Breach", "DDoS Attack",
    "Ransomware", "Privilege Escalation", "Credential Dumping",
    "Command and Control", "SQL Injection", "Cryptojacking",
    "Insider Threat", "Zero-Day Exploit", "Supply Chain Attack",
    "Brute Force Attack", "Living-off-the-Land Attack",
    "Backdoor Installation", "Business Email Compromise",
    "Credential Harvesting", "Data Leak",
    # Legacy short names from original ATTACK_TYPES list
    "Malware", "DDoS",
]


# =========================================================
# Severity Mapping
# =========================================================
SEVERITY_MAP = {
    "Phishing": "High",
    "Malware": "Medium",
    "Malware Infection": "Medium",
    "Data Breach": "Critical",
    "DDoS": "High",
    "DDoS Attack": "High",
    "Ransomware": "Critical",
    "Privilege Escalation": "Critical",
    "Credential Dumping": "High",
    "Command and Control": "High",
    "SQL Injection": "Critical",
    "Cryptojacking": "Medium",
    "Insider Threat": "High",
    "Zero-Day Exploit": "Critical",
    "Supply Chain Attack": "Critical",
    "Brute Force Attack": "Medium",
    "Living-off-the-Land Attack": "High",
    "Backdoor Installation": "High",
    "Business Email Compromise": "High",
    "Credential Harvesting": "High",
    "Data Leak": "Critical",
    "Normal": "None",
}


# =========================================================
# MITRE Mapping (Dashboard Info)
# =========================================================
MITRE_MAP = {
    "Phishing": "Initial Access / Credential Access",
    "Malware": "Execution / Persistence",
    "Malware Infection": "Execution / Persistence",
    "Data Breach": "Collection / Exfiltration",
    "DDoS": "Impact / Network Denial",
    "DDoS Attack": "Impact / Network Denial",
    "Ransomware": "Impact / Encryption",
    "Privilege Escalation": "Privilege Escalation / Defense Evasion",
    "Credential Dumping": "Credential Access / Lateral Movement",
    "Command and Control": "Command and Control / Web Protocols",
    "SQL Injection": "Initial Access / Collection",
    "Cryptojacking": "Execution / Resource Hijacking",
    "Insider Threat": "Collection / Exfiltration",
    "Zero-Day Exploit": "Initial Access / Execution",
    "Supply Chain Attack": "Initial Access / Persistence",
    "Brute Force Attack": "Credential Access / Password Spraying",
    "Living-off-the-Land Attack": "Defense Evasion / Execution",
    "Backdoor Installation": "Persistence / Defense Evasion",
    "Business Email Compromise": "Collection / Financial Fraud",
    "Credential Harvesting": "Credential Access / Input Capture",
    "Data Leak": "Exfiltration / Cloud Misconfiguration",
    "Normal": "N/A - Benign Activity",
}


# =========================================================
# AI Notes for each phase
# =========================================================
AI_NOTES = {
    "Identification": "AI matched suspicious behavior patterns",
    "Containment": "AI recommends immediate isolation",
    "Eradication": "AI detected malicious executables removed",
    "Recovery": "AI suggests restore from secure backups",
    "Lessons Learned": "AI recommends updating detection rules",
}


# =========================================================
# Playbook Templates
# =========================================================
PLAYBOOK_LIBRARY = {
    "Phishing": [
        {
            "phase": "Identification",
            "action": "Analyze email headers and confirm phishing indicators",
            "tools": ["Proofpoint", "Mimecast"],
            "response_time_min": 10,
        },
        {
            "phase": "Containment",
            "action": "Block sender domain and quarantine emails",
            "tools": ["Email Gateway", "SIEM"],
            "response_time_min": 15,
        },
        {
            "phase": "Eradication",
            "action": "Reset credentials and scan endpoints",
            "tools": ["CrowdStrike", "Active Directory"],
            "response_time_min": 30,
        },
        {
            "phase": "Recovery",
            "action": "Restore services and notify users",
            "tools": ["Backup Server"],
            "response_time_min": 60,
        },
    ],
    "Malware": [
        {
            "phase": "Identification",
            "action": "Detect suspicious processes",
            "tools": ["EDR"],
            "response_time_min": 10,
        },
        {
            "phase": "Containment",
            "action": "Isolate infected host",
            "tools": ["Firewall"],
            "response_time_min": 20,
        },
        {
            "phase": "Eradication",
            "action": "Remove malware files",
            "tools": ["Antivirus"],
            "response_time_min": 30,
        },
        {
            "phase": "Recovery",
            "action": "Restore clean backup",
            "tools": ["Backup"],
            "response_time_min": 60,
        },
    ],
    "Ransomware": [
        {
            "phase": "Identification",
            "action": "Detect encrypted files",
            "tools": ["EDR"],
            "response_time_min": 10,
        },
        {
            "phase": "Containment",
            "action": "Disconnect infected systems",
            "tools": ["Network Isolation"],
            "response_time_min": 20,
        },
        {
            "phase": "Eradication",
            "action": "Remove malicious executables",
            "tools": ["Antivirus"],
            "response_time_min": 40,
        },
        {
            "phase": "Recovery",
            "action": "Restore data from backups",
            "tools": ["Backup System"],
            "response_time_min": 90,
        },
    ],
}


# =========================================================
# Formatter for PDF / Word export
# =========================================================
def format_playbook_text(incident_id, attack_type, severity, playbook):

    text = f"""
--------------------------------------------------
AI GENERATED INCIDENT RESPONSE PLAYBOOK
--------------------------------------------------

Incident ID  : {incident_id}
Incident Type: {attack_type}
Severity     : {severity}

"""

    for i, step in enumerate(playbook, 1):
        tools = ", ".join(step["tools"])

        text += f"""
{i}. {step['phase']}
   - Action : {step['action']}
   - Tools  : {tools}
   - Time   : {step['response_time_min']} mins
   - AI Note: {step['ai_note']}
"""

    return text


def format_normal_report(incident_id, log_text, confidence):
    """Format a report for traffic classified as Normal (benign)."""
    return f"""
--------------------------------------------------
AI TRAFFIC ANALYSIS REPORT
--------------------------------------------------

Incident ID  : {incident_id}
Classification: Normal (Benign Traffic)
Confidence   : {confidence}%
Severity     : None
Action       : No response required

Log Entry    : {log_text[:200]}

VERDICT: This traffic pattern matches known benign activity signatures.
No incident response playbook is generated for normal operations.
AI confidence threshold met - traffic cleared for standard processing.
"""


def _build_incident_payload(incident_id, log_text, prediction, confidence,
                            is_normal=False, binary_confidence=None):
    """
    Shared helper to construct a rich incident structure.

    Two-stage pipeline:
    - is_normal=True: Stage 1 classified this as benign traffic
    - is_normal=False: Stage 1 flagged as attack, Stage 2 classified the type
    """
    if is_normal:
        return {
            "incident_id": incident_id,
            "log": log_text,
            "predicted": "Normal",
            "confidence": confidence,
            "binary_confidence": binary_confidence or confidence,
            "severity": "None",
            "detected_at": datetime.now().strftime("%d-%m-%Y %I:%M %p"),
            "mitre": "N/A - Benign Activity",
            "total_time": 0,
            "status": "NORMAL",
            "playbook": [],
            "playbook_text": format_normal_report(incident_id, log_text, confidence),
            "classification_stage": "Stage 1 - Binary Detection",
            "is_benign": True,
        }

    status = "ATTACK"
    severity = SEVERITY_MAP.get(prediction, "Low")
    mitre = MITRE_MAP.get(prediction, "Unknown")

    detected_dt = datetime.now()
    detected_time = detected_dt.strftime("%d-%m-%Y %I:%M %p")

    base_playbook = PLAYBOOK_LIBRARY.get(prediction, [])

    # Deep copy to avoid mutating the template dictionary
    playbook = []
    current_start = detected_dt
    for step in base_playbook:
        duration_min = step["response_time_min"]
        step_with_meta = {
            **step,
            "ai_note": AI_NOTES.get(step["phase"], "AI recommendation available"),
            "start_time": current_start.strftime("%d-%m-%Y %I:%M %p"),
            "end_time": (current_start + timedelta(minutes=duration_min)).strftime(
                "%d-%m-%Y %I:%M %p"
            ),
        }
        playbook.append(step_with_meta)
        current_start = current_start + timedelta(minutes=duration_min)

    total_time = sum(step["response_time_min"] for step in playbook)

    playbook_text = format_playbook_text(
        incident_id,
        prediction,
        severity,
        playbook,
    )

    return {
        "incident_id": incident_id,
        "log": log_text,
        "predicted": prediction,
        "confidence": confidence,
        "binary_confidence": binary_confidence,
        "severity": severity,
        "detected_at": detected_time,
        "mitre": mitre,
        "total_time": total_time,
        "status": status,
        "playbook": playbook,
        "playbook_text": playbook_text,
        "classification_stage": "Stage 1 + Stage 2",
        "is_benign": False,
    }


def _two_stage_classify(log_text):
    """
    Two-stage classification pipeline:
    Stage 1: Is this an attack or normal? (Binary)
    Stage 2: If attack, what type? (Multi-class)

    Returns: (prediction, confidence, is_normal, binary_confidence)
    """
    # Stage 1: Binary detection
    if has_normal_class and binary_model is not None:
        bin_probs = binary_model.predict_proba(
            binary_vectorizer.transform([log_text])
        )[0]
        bin_prediction = binary_model.classes_[bin_probs.argmax()]
        binary_conf = round(max(bin_probs) * 100, 2)

        if bin_prediction == "Normal" and binary_conf >= 70.0:
            # High confidence this is benign - skip Stage 2
            return "Normal", binary_conf, True, binary_conf

    else:
        binary_conf = None

    # Stage 2: Multi-class attack type classification
    mc_probs = model.predict_proba(vectorizer.transform([log_text]))[0]
    mc_prediction = model.classes_[mc_probs.argmax()]
    mc_confidence = round(max(mc_probs) * 100, 2)

    return mc_prediction, mc_confidence, False, binary_conf


# =========================================================
# MAIN FUNCTION (dataset-based - kept for reference)
# =========================================================
def simulate_incident():
    """
    Original behavior: randomly sample from the dataset.
    This is kept for offline testing but not used for real-time logs.
    """
    row = df.sample(1).iloc[0]

    incident_id = row["incident_id"]
    log_text = row["input_text"]

    prediction, confidence, is_normal, binary_conf = _two_stage_classify(log_text)

    payload = _build_incident_payload(
        incident_id, log_text, prediction, confidence,
        is_normal=is_normal, binary_confidence=binary_conf
    )
    payload["source"] = "dataset"
    return payload


# =========================================================
# Real-time log analysis entrypoint
# =========================================================
def analyze_log_text(log_text):
    """
    Analyze a *real* log line (not from the training dataset) and
    return an incident payload with two-stage classification metadata.

    Stage 1: Binary RF determines Attack vs Normal
    Stage 2: Multi-class RF determines attack type (only if Stage 1 says Attack)
    """
    incident_id = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-{random.randint(1000,9999)}"

    prediction, confidence, is_normal, binary_conf = _two_stage_classify(log_text)

    payload = _build_incident_payload(
        incident_id, log_text, prediction, confidence,
        is_normal=is_normal, binary_confidence=binary_conf
    )
    return payload
