"""
Dataset Generator for Enterprise-Scale Incident Response (10,000+ rows)
Generates high-fidelity, varied cybersecurity incident records mapped to:
- 19 MITRE ATT&CK Threat Categories
- NIST SP 800-61 Rev 2 Incident Response Lifecycle
- Authentic Enterprise Assets, Telemetry Sources, and Remediation Tools
"""

import random
import ast
import json
import pandas as pd

# Target threat profiles
THREAT_PROFILES = {
    "Ransomware": {
        "severity": ["High", "Critical"],
        "assets": [
            "Windows AD Server", "Enterprise NAS Storage", "Healthcare PACS Server",
            "Finance Database Node", "ESXi Hypervisor Cluster", "Windows 11 Workstation",
            "Core File Server", "ERP Central Database"
        ],
        "sources": [
            "EDR Alert - Suspicious File Encryption", "SentinelOne Ransomware Guard",
            "CrowdStrike Falcon OverWatch", "Microsoft Defender Ransomware Shield",
            "SIEM Alert - Mass File Renaming Spike", "FIM Alert - Canary File Modification"
        ],
        "vectors": [
            "Email Attachment (Phishing with Macro)", "Exploitation of Remote Desktop Protocol (RDP)",
            "Compromised VPN Gateway Credentials", "Drive-by Download via Malvertising",
            "Vulnerable Fortinet VPN (CVE-2024-21762)", "Stolen Credentials via RedLine Stealer"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Phishing"}, {"tactic": "Execution", "technique": "User Execution"}, {"tactic": "Impact", "technique": "Data Encrypted for Impact"}],
            [{"tactic": "Initial Access", "technique": "Exploit Remote Services"}, {"tactic": "Lateral Movement", "technique": "Remote Services"}, {"tactic": "Impact", "technique": "Inhibit System Recovery"}],
            [{"tactic": "Credential Access", "technique": "OS Credential Dumping"}, {"tactic": "Defense Evasion", "technique": "Indicator Removal"}, {"tactic": "Impact", "technique": "Data Encrypted for Impact"}]
        ],
        "tags": ["ransomware", "encryption", "windows", "vss_purge", "lateral_movement", "backup_target"],
        "tools_phase": {
            "Identification": ["CrowdStrike Falcon", "SentinelOne", "Velociraptor", "Volatility"],
            "Containment": ["EDR Host Isolation", "Palo Alto Firewall", "Active Directory IAM", "VLAN Segmentation"],
            "Eradication": ["YARA Scanner", "Sophos Clean", "Kaspersky Anti-Ransomware", "Patching Platform"],
            "Recovery": ["Veeam Immutable Backup", "Rubrik Recovery Manager", "Commvault", "Zerto Failsafe"],
            "Lessons Learned": ["Jira IR Board", "MISP Threat Intel", "Confluence KnowledgeBase", "OpenCTI"]
        }
    },
    "Data Breach": {
        "severity": ["Critical", "High"],
        "assets": [
            "Customer Database (PostgreSQL)", "AWS S3 Data Lake", "Snowflake Analytics Warehouse",
            "Linux Web Server (Nginx)", "Stripe Payment Gateway Bridge", "Production MongoDB Replica",
            "Oracle Financial Core", "BigQuery Analytics Pool"
        ],
        "sources": [
            "SIEM Alert - Anomalous Data Exfiltration", "AWS GuardDuty DNS Exfiltration Alert",
            "DLP Alert - Mass SSN / PII Egress", "CloudTrail Alert - Suspicious Snapshot Export",
            "Wazuh Alert - Unauthorized DB Dump Command", "Suricata Alert - C2 Base64 Encrypted Tunnel"
        ],
        "vectors": [
            "Exploited SQL Injection in API Gateway", "Exposed AWS Access Key in GitHub Repository",
            "Stolen Corporate Okta Session Cookie", "Compromised Third-Party Vendor Access",
            "Zero-Day in Apache Struts Framework", "Insider Database Administrator Abusing Rights"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Exploit Public-Facing Application"}, {"tactic": "Collection", "technique": "Data from Information Repositories"}, {"tactic": "Exfiltration", "technique": "Exfiltration Over C2 Channel"}],
            [{"tactic": "Credential Access", "technique": "Steal Application Access Token"}, {"tactic": "Collection", "technique": "Automated Collection"}, {"tactic": "Exfiltration", "technique": "Exfiltration to Cloud Storage"}]
        ],
        "tags": ["data_breach", "exfiltration", "database", "pii", "gdpr", "cloud_storage", "api_compromise"],
        "tools_phase": {
            "Identification": ["Splunk SIEM", "Wazuh HIDS", "AWS CloudTrail", "Datadog Cloud SIEM"],
            "Containment": ["WAF Rate Limiter", "AWS IAM Revocation", "Database Connection Termination", "Firewall IP Drop"],
            "Eradication": ["Tenable Nessus", "Burp Suite Enterprise", "GitGuardian Secret Revoker", "YARA Engine"],
            "Recovery": ["Database Point-in-Time Restore", "Okta MFA Force Reset", "KMS Key Rotation", "FIM Audit"],
            "Lessons Learned": ["GDPR / Legal Incident Dossier", "MISP Threat Sharing", "SOC Post-Mortem Wiki"]
        }
    },
    "Phishing": {
        "severity": ["Medium", "High"],
        "assets": [
            "Employee Email Accounts", "Executive M365 Mailboxes", "HR Corporate Inbox",
            "Finance Department Inboxes", "Helpdesk Support Exchange", "Sales Enablement CRM"
        ],
        "sources": [
            "Email Gateway Alert - Suspicious QR Code", "Proofpoint Targeted Attack Protection",
            "Mimecast Malicious Attachment Alert", "Microsoft Defender for Office 365",
            "User Reported Email via PhishAlarm", "Google Workspace Spam Anomaly Trigger"
        ],
        "vectors": [
            "Spear Phishing with EvilProxy AiTM Link", "Spoofed CEO Wire Transfer Notification",
            "Fake Microsoft MFA Re-authentication Lure", "Invoice PDF with Embedded Cloudflare Worker Link",
            "Macro-Enabled Excel Document in Zip Archive", "LinkedIn InMail Credential Harvesting"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Phishing"}, {"tactic": "Credential Access", "technique": "Credentials from Password Stores"}],
            [{"tactic": "Initial Access", "technique": "Spearphishing Attachment"}, {"tactic": "Execution", "technique": "Malicious Link Execution"}]
        ],
        "tags": ["phishing", "email", "aitm", "credential_theft", "social_engineering", "m365"],
        "tools_phase": {
            "Identification": ["Proofpoint TAP", "Mimecast Analyzer", "Cofense Triage", "VirusTotal Intelligence"],
            "Containment": ["Exchange Online Purge", "Domain Egress Block", "Office 365 Quarantine", "Palo Alto Sinkhole"],
            "Eradication": ["Active Directory Session Revoke", "Azure AD Sign-in Invalidation", "CrowdStrike Host Sweep"],
            "Recovery": ["User Notification Portal", "KnowBe4 Simulation Enforce", "Password Vault Reset"],
            "Lessons Learned": ["KnowBe4 Awareness Training", "Email Security Policy Update", "SOC Debrief Note"]
        }
    },
    "DDoS Attack": {
        "severity": ["High", "Critical"],
        "assets": [
            "Public Web Gateway", "E-Commerce Checkout Front", "DNS Authoritative Server",
            "BGP Anycast Edge Routers", "Corporate VPN Concentrator", "API Ingress Load Balancer"
        ],
        "sources": [
            "Cloudflare Magic Transit Alert", "Akamai Prolexic Traffic Spike Trigger",
            "AWS Shield DDoS Anomaly Detected", "NetFlow Alert - SYN Flood Exceeding 40Gbps",
            "F5 BIG-IP LTM High CPU Alert", "Nginx Rate-Limiter Exhaustion Alert"
        ],
        "vectors": [
            "Mirai Botnet DNS Amplification", "TCP SYN Flood targeting Port 443",
            "HTTP/2 Rapid Reset Exploit (CVE-2023-44487)", "Memcached UDP Amplification Flood",
            "Slowloris Layer 7 Connection Exhaustion", "Distributed NTP Reflection Attack"
        ],
        "mitre": [
            [{"tactic": "Impact", "technique": "Network Denial of Service"}, {"tactic": "Impact", "technique": "Direct Network Flood"}],
            [{"tactic": "Impact", "technique": "Application Exhaustion Flood"}, {"tactic": "Command and Control", "technique": "Botnet"}]
        ],
        "tags": ["ddos", "botnet", "syn_flood", "availability", "cloudflare", "volumetric_attack"],
        "tools_phase": {
            "Identification": ["Cloudflare Analytics", "Wireshark Packet Probe", "FastNetMon", "NetFlow Analyzer"],
            "Containment": ["Cloudflare Under Attack Mode", "Akamai Scrubbing Center", "BGP Blackhole Routing", "AWS Shield Auto-Mitigate"],
            "Eradication": ["Firewall Geo-IP Blocking", "Snort Rate-Limiting Rules", "WAF Challenge Enforce"],
            "Recovery": ["Load Balancer Health Recheck", "Nagios Service Verification", "CDN Cache Warmup"],
            "Lessons Learned": ["DDoS Simulation (hping3)", "ISP Uplink Capacity Upgrade", "SLA Incident Review"]
        }
    },
    "Malware Infection": {
        "severity": ["High", "Medium"],
        "assets": [
            "Windows File Server", "Developer Ubuntu Laptop", "Finance Desktop System",
            "Point of Sale (POS) Terminal", "Manufacturing HMI Terminal", "Research Lab VM"
        ],
        "sources": [
            "CrowdStrike Falcon Host Sensor", "Microsoft Defender Antivirus Alert",
            "Malwarebytes Endpoint Protection", "VirusTotal API Hash Match Trigger",
            "Sysmon Event ID 1 (Process Creation)", "Snort Alert - Known Emotet C2 Traffic"
        ],
        "vectors": [
            "Drive-by Download via Compromised CMS", "Infected USB Thumb Drive inserted into Host",
            "Malicious Torrent Download by Insider", "Signed Executable with Stolen Cert",
            "Trojanized Putty.exe Binary", "Cobalt Strike Beacon Staged Download"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Drive-by Compromise"}, {"tactic": "Execution", "technique": "Malicious File Execution"}, {"tactic": "Persistence", "technique": "Registry Run Keys"}],
            [{"tactic": "Initial Access", "technique": "Replication Through Removable Media"}, {"tactic": "Execution", "technique": "Shared Modules"}]
        ],
        "tags": ["malware", "trojan", "endpoint", "c2", "persistence", "edr", "cobalt_strike"],
        "tools_phase": {
            "Identification": ["CrowdStrike Falcon", "VirusTotal Enterprise", "Velociraptor", "Process Explorer"],
            "Containment": ["Network Isolation via EDR", "Firewall IP Quarantine", "Endpoint Local Port Block"],
            "Eradication": ["YARA Signature Scan", "Malwarebytes Commercial", "Autoruns Registry Cleaner"],
            "Recovery": ["Veeam Endpoint Recovery", "Reimage via Microsoft Intune", "SIEM Re-infection Watch"],
            "Lessons Learned": ["Endpoint Security Hardening", "USB Device Control Policy", "MISP Rule Update"]
        }
    },
    "Privilege Escalation": {
        "severity": ["Critical", "High"],
        "assets": [
            "Linux Application Server", "Active Directory Domain Controller", "Kubernetes Master Node",
            "Internal GitLab Server", "Payment Processing Engine", "Database Host (CentOS)"
        ],
        "sources": [
            "Auditd Alert - SUID Binary Abuse", "SIEM Alert - Anomalous Root Privilege Grant",
            "Falco Alert - Container Privilege Escalation", "Windows Security Event ID 4672 (Admin Logon)",
            "Qualys Guard - Unpatched Kernel Flaw Trigger", "Microsoft Sentinel Identity Threat"
        ],
        "vectors": [
            "Linux Kernel Dirty Cred (CVE-2022-0847)", "Windows PrintNightmare (CVE-2021-34527)",
            "Polkit pkexec Vulnerability (PwnKit)", "Abuse of Sudo Privileges via CVE-2021-3156",
            "Misconfigured Windows Unquoted Service Path", "Kubernetes Service Account Token Theft"
        ],
        "mitre": [
            [{"tactic": "Privilege Escalation", "technique": "Exploitation for Privilege Escalation"}, {"tactic": "Defense Evasion", "technique": "Process Injection"}],
            [{"tactic": "Privilege Escalation", "technique": "Sudo and Sudo Caching"}, {"tactic": "Persistence", "technique": "Create Account"}]
        ],
        "tags": ["privilege_escalation", "root", "kernel_exploit", "cve", "suid", "linux", "activedirectory"],
        "tools_phase": {
            "Identification": ["Auditd Audit Tool", "Splunk SIEM", "Falco Container Monitor", "LinPEAS Output Review"],
            "Containment": ["Local User Lockout", "Server Network Isolation", "SSH Access Severance"],
            "Eradication": ["Kernel Security Patching", "Sudoers Config Sanitizer", "Rootkit Hunter (rkhunter)"],
            "Recovery": ["System Re-baseline via Ansible", "Least-Privilege Role Enforce", "SIEM Audit Logging Watch"],
            "Lessons Learned": ["Hardening CIS Benchmarks", "Periodic Vulnerability Scan Plan", "Architecture Review"]
        }
    },
    "Credential Dumping": {
        "severity": ["Medium", "High"],
        "assets": [
            "Windows 11 Workstation", "Domain Controller VM", "Jump Server (Bastion)",
            "Engineering Terminal", "Citrix VDI Host"
        ],
        "sources": [
            "EDR Alert - LSASS Memory Read Attempt", "Sysmon Event ID 10 - ProcessAccess to lsass.exe",
            "Microsoft Defender for Identity Alert", "Carbon Black Alert - Mimikatz Invocation"
        ],
        "vectors": [
            "Mimikatz Execution via PowerShell", "Procdump Utility dumping LSASS memory",
            "SAM Registry Hive Export via Reg.exe", "Extracting NTDS.dit from Domain Controller",
            "Dumping Chrome & Edge Saved Credentials"
        ],
        "mitre": [
            [{"tactic": "Credential Access", "technique": "OS Credential Dumping"}, {"tactic": "Credential Access", "technique": "LSASS Memory"}],
            [{"tactic": "Credential Access", "technique": "Security Account Manager"}, {"tactic": "Lateral Movement", "technique": "Pass the Hash"}]
        ],
        "tags": ["credential_dumping", "mimikatz", "lsass", "active_directory", "pass_the_hash", "windows"],
        "tools_phase": {
            "Identification": ["Carbon Black EDR", "Volatility Memory Workbench", "Windows Event Viewer"],
            "Containment": ["Domain Password Global Expire", "Isolate Compromised Host", "Disable Krbtgt Account"],
            "Eradication": ["YARA Memory Sweep", "Purge Obfuscated PowerShell Modules", "Enable Credential Guard"],
            "Recovery": ["Enforce LAPS (Local Admin Password Solution)", "Rollout FIDO2 Keys", "SIEM Watch"],
            "Lessons Learned": ["Enforce RunAsPPL on LSASS", "Privileged Access Workstations Policy", "SOC Debrief"]
        }
    },
    "Command and Control": {
        "severity": ["High", "Critical"],
        "assets": [
            "Linux Production Worker", "Windows Core Workstation", "Edge Firewall Appliance",
            "AWS VPC Gateway Instance", "Internal Proxy Node"
        ],
        "sources": [
            "Zeek Alert - Periodic Beaconing to External IP", "Palo Alto Networks DNS Security Sinkhole",
            "Suricata Alert - Metasploit Reverse Shell Handshake", "Wazuh Alert - Unauthorized Outbound TCP Port 4444"
        ],
        "vectors": [
            "Cobalt Strike Malleable C2 Beacon", "DNS Tunneling using dnscat2",
            "HTTPS Encrypted Reverse Shell to Dynamic DNS", "Telegram Bot API utilized as C2 Channel",
            "Sliver C2 Framework Implant Execution"
        ],
        "mitre": [
            [{"tactic": "Command and Control", "technique": "Application Layer Protocol"}, {"tactic": "Command and Control", "technique": "Web Protocols"}],
            [{"tactic": "Command and Control", "technique": "DNS Tunneling"}, {"tactic": "Command and Control", "technique": "Encrypted Channel"}]
        ],
        "tags": ["c2", "beaconing", "dns_tunnel", "reverse_shell", "cobalt_strike", "network"],
        "tools_phase": {
            "Identification": ["Zeek Network Security Monitor", "Wireshark Packet Analysis", "RITA Beacon Hunter"],
            "Containment": ["NextGen Firewall Domain Drop", "Null-Route Malicious IP", "EDR Process Kill"],
            "Eradication": ["Implant Binary Removal via YARA", "Snort Rule Deployment", "Persistence Cron Purge"],
            "Recovery": ["Rebuild Endpoint via Puppet", "Proxy SSL Decryption Audit", "Continuous Network Egress Scan"],
            "Lessons Learned": ["Zero-Trust Network Architecture Upgrade", "Threat Intel Ingestion Automation", "SOC Report"]
        }
    },
    "SQL Injection": {
        "severity": ["Critical", "High"],
        "assets": [
            "Customer Database Server", "E-Commerce Web Portal", "API Backend Host",
            "Enterprise Inventory SQL Server", "Partner Portal Database"
        ],
        "sources": [
            "ModSecurity WAF Alert - SQL Tautology Detected", "Cloudflare WAF - UNION SELECT Pattern",
            "Splunk Alert - High Database Error Rate (ORA-01756)", "AWS WAF SQLi Rule Evaluation Trigger"
        ],
        "vectors": [
            "Unsanitized Input in Login Authentication Field", "Blind Time-Based SQLi in Search Parameter",
            "Second-Order SQLi in User Profile Bio", "Error-Based SQL Injection via REST Endpoint",
            "Automated SQLMap Crawl targeting Checkout"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Exploit Public-Facing Application"}, {"tactic": "Collection", "technique": "Data from Information Repositories"}],
            [{"tactic": "Collection", "technique": "Data from Databases"}, {"tactic": "Exfiltration", "technique": "Exfiltration Over Web Service"}]
        ],
        "tags": ["sql_injection", "database", "waf", "owasp_top10", "data_extraction", "web_exploit"],
        "tools_phase": {
            "Identification": ["ModSecurity Logs", "Splunk Database Monitor", "Burp Suite Scanner"],
            "Containment": ["WAF Rule Hardening", "Offending IP Address Drop", "Database Read-Only Mode"],
            "Eradication": ["Parameterize Queries in Source Code", "Deploy ORM Validation Layer", "Database Schema Audit"],
            "Recovery": ["Audit Modified Database Records", "Restore Clean Table Snapshot", "DAST Verification Run"],
            "Lessons Learned": ["Static Code Analysis (SonarQube) in CI/CD", "Developer OWASP Training", "SOC Report"]
        }
    },
    "Cryptojacking": {
        "severity": ["Medium", "Low"],
        "assets": [
            "Kubernetes Worker Nodes", "AWS Lambda Functions Pool", "Linux Compute Server",
            "GPU AI Training Rig", "DevOps Jenkins Agent"
        ],
        "sources": [
            "CloudWatch Alert - Sustained 100% CPU Usage", "AWS GuardDuty - CryptoCurrency Mining Domain Query",
            "Datadog Alert - XMRig Process Execution", "Sysdig Alert - Stratum Protocol Outbound Connection"
        ],
        "vectors": [
            "Unauthenticated Docker Daemon API Exploited", "Compromised AWS Secret Key with EC2 Launch Privileges",
            "Vulnerable Redis Instance (CVE-2022-0543)", "Malicious Dependency in Internal Python Package",
            "Rogue Jenkins Build Script executing XMRig"
        ],
        "mitre": [
            [{"tactic": "Execution", "technique": "Command and Scripting Interpreter"}, {"tactic": "Impact", "technique": "Resource Hijacking"}],
            [{"tactic": "Initial Access", "technique": "Valid Accounts"}, {"tactic": "Impact", "technique": "Compute Hijacking"}]
        ],
        "tags": ["cryptojacking", "xmrig", "cpu_exhaustion", "monero", "cloud_cost", "docker"],
        "tools_phase": {
            "Identification": ["Datadog Infrastructure Map", "CloudWatch Metrics", "Linux top/htop/pidstat"],
            "Containment": ["Terminate Rogue Containers", "Revoke Compromised AWS IAM Credentials", "Block Mining Pool IPs"],
            "Eradication": ["Delete Hidden Cron Jobs (/etc/cron.d)", "Clean /tmp and /var/tmp Executables", "Patch Redis"],
            "Recovery": ["Verify Compute Workload Performance", "Re-deploy Clean Docker Images", "Cloud Cost Budget Alert"],
            "Lessons Learned": ["Enforce Mandatory Docker Socket Auth", "Cloud IAM Least Privilege", "Audit Review"]
        }
    },
    "Insider Threat": {
        "severity": ["High", "Critical"],
        "assets": [
            "Intellectual Property Repositories", "Customer CRM Database", "Financial Accounting Share",
            "Executive Private Folders", "Source Code Bitbucket Server"
        ],
        "sources": [
            "Forcepoint DLP Alert - Mass Download of Proprietary CAD Files",
            "Splunk UBA (User Behavior Analytics) - Anomalous Off-Hours Data Access",
            "Microsoft Purview - Sensitive Label Document Exfiltration via USB",
            "CyberArk PAS - Unauthorized Vault Credential Checkout"
        ],
        "vectors": [
            "Departing Employee Copying Client Database to Personal Cloud",
            "Disgruntled System Administrator Creating Rogue SSH Keys",
            "Privileged Account Credential Abuse for Personal Profit",
            "Employee Installing Shadow IT Dropbox Client on Workstation",
            "Unauthorized Modification of Financial Ledger by Accounting Staff"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Valid Accounts"}, {"tactic": "Collection", "technique": "Data from Information Repositories"}],
            [{"tactic": "Exfiltration", "technique": "Exfiltration Over Physical Medium"}, {"tactic": "Impact", "technique": "Data Manipulation"}]
        ],
        "tags": ["insider_threat", "dlp", "data_theft", "unauthorized_access", "uba", "privilege_abuse"],
        "tools_phase": {
            "Identification": ["Splunk UBA", "Forcepoint DLP", "Auditd Server Audit", "CyberArk Telemetry"],
            "Containment": ["Immediate Active Directory Suspension", "Revoke Building Badge Access", "Suspend Cloud SSO Token"],
            "Eradication": ["Confiscate Hardware for Forensics", "Revoke Rogue SSH Keys & Tokens", "Audit Git Commit History"],
            "Recovery": ["Verify Integrity of Databases", "Rollback Unauthorized Ledger Changes", "Legal Forensics Snapshot"],
            "Lessons Learned": ["Executive IR & HR Legal Briefing", "Strengthen DLP Policy Rules", "Dual-Control Implementation"]
        }
    },
    "Zero-Day Exploit": {
        "severity": ["Critical"],
        "assets": [
            "Corporate Edge Firewall", "Enterprise SSL-VPN Concentrator", "Public Web Ingress Gateway",
            "VMware vCenter Server", "Microsoft Exchange Server"
        ],
        "sources": [
            "EDR Heuristic Alert - Unknown Memory Exploitation Technique",
            "Suricata Alert - Anomalous Shellcode Payload in HTTPS Payload",
            "SIEM Alert - Crash Dump Generated Following Unprecedented Network Probe",
            "Dark Web Threat Intel Match on Proprietary Appliance"
        ],
        "vectors": [
            "Zero-Day Remote Code Execution in VPN Gateway Firmware",
            "Unpatched Memory Corruption Vulnerability in Hypervisor",
            "Undocumented Flaw in Mail Server Deserialization Routine",
            "Zero-Day Remote File Inclusion in Web Infrastructure Component",
            "Pre-Auth Remote Code Execution in Enterprise Core Router"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Exploit Public-Facing Application"}, {"tactic": "Execution", "technique": "Native API"}],
            [{"tactic": "Defense Evasion", "technique": "Exploitation for Evasion"}, {"tactic": "Persistence", "technique": "Component Firmware"}]
        ],
        "tags": ["zero_day", "rce", "cve_unknown", "firmware", "exploit", "critical_infrastructure"],
        "tools_phase": {
            "Identification": ["Ghidra Reverse Engineering", "Memory Dump Analyzer (Volatility)", "Wireshark PCAP Capture"],
            "Containment": ["Physical Network Cable Disconnect", "Deploy Emergency WAF Virtual Patch", "Isolate Management VLAN"],
            "Eradication": ["Apply Vendor Emergency Hotfix", "Re-flash Hardware Firmware from Trusted Image", "Purge Implant"],
            "Recovery": ["Staged Service Restoration", "Full Integrity Validation Scan", "Continuous Deep Packet Inspection"],
            "Lessons Learned": ["CISA / CERT Disclosure Submission", "Red Team Emulation of Exploit", "Post-Mortem Review"]
        }
    },
    "Supply Chain Attack": {
        "severity": ["Critical", "High"],
        "assets": [
            "Continuous Integration (CI/CD) Pipeline", "Internal Package Registry (Nexus/Artifactory)",
            "Developer Build Machines", "Production Fleet Containers", "Firmware Distribution Portal"
        ],
        "sources": [
            "Snyk Security Alert - Malicious Dependency in Production Build",
            "GitHub Dependabot - Backdoored Transitive NPM Package",
            "CrowdStrike Falcon - Code-Signing Certificate Abuse Alert",
            "Aqua Security - Compromised Base Docker Image Detected"
        ],
        "vectors": [
            "Typosquatting Package published on Public PyPI Repository",
            "Compromised Upstream Open-Source Contributor Credentials",
            "SolarWinds-style Build-time DLL Injection during Compilation",
            "Malicious Action injected into GitHub Actions CI/CD Workflow",
            "Hardware Vendor supplying modified Firmware Board Component"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Supply Chain Compromise"}, {"tactic": "Execution", "technique": "Command and Scripting Interpreter"}],
            [{"tactic": "Defense Evasion", "technique": "Subvert Trust Controls"}, {"tactic": "Persistence", "technique": "Supply Chain Insertion"}]
        ],
        "tags": ["supply_chain", "solarwinds", "npm", "pypi", "cicd", "open_source", "code_injection"],
        "tools_phase": {
            "Identification": ["Snyk Container Scanner", "Aqua Security Trivy", "Git Diff Verification", "Sigstore Verifier"],
            "Containment": ["Halt Automated CI/CD Deployments", "Revoke Package Signing Keys", "Block Compromised Repository"],
            "Eradication": ["Pin Known-Good Dependency Hashes", "Rebuild All Software Artifacts from Source", "Purge Cache"],
            "Recovery": ["Re-deploy Verified Signed Containers", "Perform Software Bill of Materials (SBOM) Audit", "Verify Customers"],
            "Lessons Learned": ["Enforce Mandatory SBOM Generation", "Implement Strict Dependency Pinning", "Audit Review"]
        }
    },
    "Brute Force Attack": {
        "severity": ["Medium", "Low"],
        "assets": [
            "Corporate VPN Gateway", "SSH Bastion Host", "Office 365 Web Login",
            "Remote Desktop (RDP) Server", "FTP Backup Server"
        ],
        "sources": [
            "Fail2Ban Alert - 100+ Failed Logins from Single Subnet",
            "Active Directory Event ID 4625 (Failed Account Logon Spike)",
            "Azure AD Identity Protection - Password Spray Detected",
            "Snort IDS Alert - Hydra SSH Dictionary Attack Signature"
        ],
        "vectors": [
            "Distributed Password Spraying across 10,000 Usernames",
            "Dictionary Attack on Exposed SSH Port 22 using Hydra",
            "Credential Stuffing with Leaked Combo List",
            "RDP Port 3389 Automated Dictionary Brute Force Tool",
            "WordPress XML-RPC Multicall Brute Force Probe"
        ],
        "mitre": [
            [{"tactic": "Credential Access", "technique": "Brute Force"}, {"tactic": "Credential Access", "technique": "Password Spraying"}],
            [{"tactic": "Initial Access", "technique": "Valid Accounts"}, {"tactic": "Credential Access", "technique": "Credential Stuffing"}]
        ],
        "tags": ["brute_force", "password_spray", "credential_stuffing", "hydra", "rdp", "ssh", "fail2ban"],
        "tools_phase": {
            "Identification": ["Splunk Authentication Dashboard", "Fail2Ban Logs", "Azure AD Identity Protection"],
            "Containment": ["Automated IP Ban via Firewall", "Account Temporary Lockout Policy", "Enforce Geoblocking"],
            "Eradication": ["Identify and Reset Weak User Passwords", "Audit Compromised Accounts", "Disable Legacy Protocols"],
            "Recovery": ["Mandate Multi-Factor Authentication (MFA)", "Re-enable Locked Accounts safely", "Continuous Audit"],
            "Lessons Learned": ["Enforce Complex Password Policies", "Deploy CAPTCHA on Public Logins", "SOC Review"]
        }
    },
    "Living-off-the-Land Attack": {
        "severity": ["High", "Medium"],
        "assets": [
            "Enterprise Domain Controller", "Windows Administration Terminal", "Cloud Bastion Host",
            "File Server Cluster", "DevOps Server Node"
        ],
        "sources": [
            "Sysmon Event ID 1 - Certutil.exe Downloading URL from Internet",
            "CrowdStrike Falcon - LOLBAS WMI Executing Remote Process",
            "Microsoft Sentinel - Mshta.exe Executing Inline VBScript",
            "EDR Behavioral Alert - Rundll32.exe Loading Unsigned DLL"
        ],
        "vectors": [
            "Attacker using certutil.exe to download Second-Stage Payload",
            "Bitsadmin used for stealthy asynchronous file transfers",
            "PowerShell encoded command execution bypassing ExecutionPolicy",
            "Wmic process call create used for remote execution",
            "Regsvr32.exe executing remote SCT scriptlet (Squiblydoo)"
        ],
        "mitre": [
            [{"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution"}, {"tactic": "Execution", "technique": "Windows Management Instrumentation"}],
            [{"tactic": "Defense Evasion", "technique": "Rundll32"}, {"tactic": "Command and Control", "technique": "Ingress Tool Transfer"}]
        ],
        "tags": ["lolbas", "certutil", "powershell", "wmi", "evasion", "native_tools", "windows"],
        "tools_phase": {
            "Identification": ["Sysmon Modular Config", "CrowdStrike Behavioral Analytics", "Sigma Rules Engine"],
            "Containment": ["Terminate Parent Command Shell", "Isolate Endpoint via EDR", "Enforce AppLocker Policy"],
            "Eradication": ["Delete Staged Files from AppData", "Remove Scheduled Tasks created via Schtasks", "Audit Script Logs"],
            "Recovery": ["Verify System File Checker (SFC /scannow)", "Enable Constrained Language Mode", "Re-evaluate Host"],
            "Lessons Learned": ["Block Unnecessary LOLBAS via AppLocker/WDAC", "PowerShell Script Block Logging", "SOC Debrief"]
        }
    },
    "Backdoor Installation": {
        "severity": ["High", "Critical"],
        "assets": [
            "Core Web Server (Linux)", "VPN Concentrator Firmware", "Corporate Router",
            "Database Host Server", "Internal Proxy Node"
        ],
        "sources": [
            "Tripwire FIM Alert - Modified SSH Daemon Binary",
            "AIDE (Advanced Intrusion Detection Environment) - /bin/login Hash Mismatch",
            "ClamAV Alert - PHP WebShell Detected in /var/www/uploads",
            "YARA Scan Trigger - Chopper WebShell Signature Match"
        ],
        "vectors": [
            "WebShell dropped via File Upload Vulnerability (CVE-2023-38646)",
            "Trojanized OpenSSH Binary replacing standard sshd",
            "Malicious Kernel Module (Rootkit) hooked into Syscalls",
            "Persistence cronjob executing bash reverse shell every midnight",
            "Shadow Administrative Account created with UID 0 in /etc/passwd"
        ],
        "mitre": [
            [{"tactic": "Persistence", "technique": "Server Software Component"}, {"tactic": "Persistence", "technique": "Web Shell"}],
            [{"tactic": "Defense Evasion", "technique": "Rootkit"}, {"tactic": "Persistence", "technique": "Create Account"}]
        ],
        "tags": ["backdoor", "webshell", "rootkit", "persistence", "ssh_tamper", "linux", "fim"],
        "tools_phase": {
            "Identification": ["AIDE File Integrity Checker", "Tripwire FIM", "YARA WebShell Rules", "Chkrootkit"],
            "Containment": ["Shutdown Web Service Immediately", "Isolate Server from LAN", "Block Outbound C2 Ports"],
            "Eradication": ["Re-install OS Packages from Official Repositories", "Purge WebShell Files", "Remove Rogue UIDs"],
            "Recovery": ["Deploy Immutable Containerized Web App", "Audit SSH Key Permissions", "FIM Continuous Monitoring"],
            "Lessons Learned": ["Make Web Upload Directory Non-Executable", "Implement Read-Only Root Filesystems", "SOC Review"]
        }
    },
    "Business Email Compromise": {
        "severity": ["High", "Critical"],
        "assets": [
            "CFO Corporate Mailbox", "VP of Supply Chain Email", "Controller M365 Account",
            "Treasury Operations Mailbox", "Executive Assistant Inbox"
        ],
        "sources": [
            "Microsoft 365 Alert - Inbox Forwarding Rule Created to External Mail",
            "Proofpoint CASB - Impossible Travel Logon Detected (Nigeria/US within 1 hr)",
            "Finance Department Alert - Request to Divert $2.4M Vendor Wire Payment",
            "Abnormal Security - Executive Impersonation in Email Headers"
        ],
        "vectors": [
            "Compromised Credentials via Credential Stuffing Campaign",
            "Session Hijacking using Stolen OAuth Refresh Token",
            "Hidden Outlook Forwarding Rule sending copies of emails with 'Invoice'",
            "Lookalike Domain Registration (e.g. companny.com instead of company.com)",
            "Compromised Vendor Mailbox sending Legitimate-looking Payment Updates"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Valid Accounts"}, {"tactic": "Collection", "technique": "Email Collection"}],
            [{"tactic": "Collection", "technique": "Email Forwarding Rule"}, {"tactic": "Impact", "technique": "Financial Fraud"}]
        ],
        "tags": ["bec", "wire_fraud", "email_forwarding", "oauth_theft", "executive_impersonation", "financial_loss"],
        "tools_phase": {
            "Identification": ["M365 Unified Audit Log", "Proofpoint Threat Response", "Abnormal Security Portal"],
            "Containment": ["Force Global Sign-out across M365", "Delete Malicious Mail Forwarding Rules", "Notify Bank Recall"],
            "Eradication": ["Revoke Suspicious Enterprise OAuth Apps", "Reset Account Password and MFA Tokens", "Audit Audit Logs"],
            "Recovery": ["Verify All Inbound Vendor Wire Instructions verbally", "Restore Missing Emails", "Monitor Account"],
            "Lessons Learned": ["Enforce Dual-Signoff for Payments > $10,000", "Block Automatic Mail Forwarding", "SOC Review"]
        }
    },
    "Credential Harvesting": {
        "severity": ["High", "Medium"],
        "assets": [
            "Corporate SSO Gateway", "Customer Facing Auth Portal", "Active Directory Federation Server",
            "VPN Portal Interface", "Employee Internal Intranet"
        ],
        "sources": [
            "F5 Distributed Cloud Bot Defense - Automated Form Injection Attempt",
            "WAF Alert - Keystroke Logging Script Injected in Payment Page (Magecart)",
            "Cloudflare Alert - Mass Credential Verification Endpoint Abuse",
            "SIEM Alert - High Frequency of Token Generation Requests"
        ],
        "vectors": [
            "Magecart Digital Skimmer injected via Compromised CDN Library",
            "Cloned Internal SSO Login Page hosted on Typo Domain",
            "Browser Extension Stealer deployed to Employee Workstations",
            "Fake Corporate Survey Google Form soliciting Network Credentials",
            "Man-in-the-Middle Wi-Fi Rogue AP in Executive Lounge"
        ],
        "mitre": [
            [{"tactic": "Credential Access", "technique": "Credentials from Password Stores"}, {"tactic": "Collection", "technique": "Input Capture"}],
            [{"tactic": "Credential Access", "technique": "Steal Web Session Cookie"}, {"tactic": "Collection", "technique": "Automated Collection"}]
        ],
        "tags": ["credential_harvesting", "magecart", "skimmer", "sso", "form_jacking", "token_theft"],
        "tools_phase": {
            "Identification": ["Content Security Policy (CSP) Violation Logs", "WAF Telemetry", "Splunk Auth Stream"],
            "Containment": ["Deploy Strict Subresource Integrity (SRI)", "Takedown Fake Phishing Landing Page", "Block Exfiltration Domain"],
            "Eradication": ["Purge Rogue Scripts from Web CDN", "Force Enterprise Password Expiry", "Audit Compromised Sessions"],
            "Recovery": ["Mandate Hardware FIDO2 Security Keys", "Notify Potentially Impacted Users", "Monitor Logs"],
            "Lessons Learned": ["Enforce Strict CSP with Nonce", "Regular Third-Party Library Audits", "SOC Review"]
        }
    },
    "Data Leak": {
        "severity": ["Critical", "High"],
        "assets": [
            "AWS S3 Public Storage Bucket", "Azure Blob Container", "GitHub Enterprise Org",
            "Google Drive Shared Folder", "Elasticsearch Cluster Interface"
        ],
        "sources": [
            "AWS Security Hub - S3 Bucket Allows Global Read Access",
            "TruffleHog Alert - Hardcoded AWS Secret Key Found in Public Repo",
            "Shodan Monitor - Open Elasticsearch Port 9200 Exposed to Internet",
            "Symantec DLP - Confidential Blueprint Shared to Public Web Link"
        ],
        "vectors": [
            "DevOps Engineer unintentionally changing S3 Bucket ACL to Public",
            "Junior Developer committing Production .env file with Passwords to GitHub",
            "Elasticsearch DB deployed with default zero-authentication configuration",
            "Confidential Financial Spreadsheet uploaded to Public Anonymous File Share",
            "Exposed Swagger UI documentation detailing internal unauthenticated APIs"
        ],
        "mitre": [
            [{"tactic": "Initial Access", "technique": "Cloud Misconfiguration"}, {"tactic": "Collection", "technique": "Data from Cloud Storage"}],
            [{"tactic": "Exfiltration", "technique": "Exfiltration to Cloud Storage"}, {"tactic": "Impact", "technique": "Data Destruction"}]
        ],
        "tags": ["data_leak", "s3_bucket", "misconfiguration", "github_secrets", "elasticsearch", "public_exposure"],
        "tools_phase": {
            "Identification": ["AWS Security Hub", "TruffleHog Enterprise", "Shodan Monitor", "CloudCheckr Audit"],
            "Containment": ["Enable S3 Public Access Block immediately", "Revoke Compromised API Keys in IAM", "Firewall DB Port"],
            "Eradication": ["Audit Cloud Access Logs to Identify Downloader IPs", "Purge Leaked Secrets from Git History", "Enforce Vault"],
            "Recovery": ["Assess Data Breach Disclosure Thresholds (GDPR/HIPAA)", "Notify Legal / Regulatory Teams", "Verify FIM"],
            "Lessons Learned": ["Deploy Pre-Commit Git Hooks (TruffleHog)", "Enforce Infrastructure-as-Code Policy", "SOC Review"]
        }
    },
    "Normal": {
        "severity": ["None", "Info"],
        "assets": [
            "Corporate Workstation", "Linux Application Server", "Employee Laptop",
            "Windows File Server", "Internal Web Portal", "Print Server",
            "DNS Recursive Resolver", "Corporate DHCP Server", "Email Relay Gateway",
            "Internal Wiki Server", "Development VM", "Backup Rotation Server",
            "Network Time Protocol (NTP) Host", "Internal Load Balancer",
            "Corporate VPN Gateway", "Build Pipeline Agent", "Monitoring Dashboard Host",
            "Database Read Replica", "CDN Edge Cache Node", "Internal API Gateway"
        ],
        "sources": [
            "Routine System Health Check", "Scheduled Vulnerability Scan Completed",
            "SIEM Baseline Activity Log", "Automated Backup Verification Report",
            "Network Uptime Monitor Heartbeat", "Routine Patch Management Audit",
            "Certificate Expiry Pre-Check Scanner", "Compliance Audit Trail Logger",
            "Scheduled Penetration Test Report", "Infrastructure Capacity Monitor",
            "Service Desk Ticket Resolution Log", "Automated Software Update Notification",
            "Employee Onboarding Provisioning Event", "DHCP Lease Renewal Activity",
            "NTP Time Synchronization Event", "DNS Query Cache Refresh Cycle",
            "Load Balancer Health Probe Ping", "Firewall Rule Audit Summary",
            "Active Directory Group Policy Refresh", "Cloud Cost Optimization Report"
        ],
        "vectors": [
            "Standard user login via corporate SSO portal",
            "Routine password change by employee via self-service portal",
            "Scheduled automated backup completing successfully on target host",
            "Normal HTTP GET request to company intranet homepage",
            "Employee accessing shared network drive for project files",
            "Routine DNS resolution query for internal domain services",
            "Automated certificate renewal via ACME protocol completing on schedule",
            "Standard DHCP lease assignment for new device joining corporate WiFi",
            "Normal outbound SMTP traffic from corporate email relay",
            "Routine Windows Update download via WSUS internal server",
            "Employee submitting approved expense report through internal portal",
            "Standard SSH session to development server by authorized developer",
            "Automated CI/CD pipeline build triggered by approved merge request",
            "Routine database connection pool health check returning OK status",
            "Normal NTP synchronization between internal servers and upstream stratum",
            "Employee accessing HR portal for benefits enrollment during open period",
            "Standard VPN connection established from approved remote office location",
            "Scheduled antivirus definition update propagating to endpoint fleet",
            "Routine LDAP bind operation for user authentication at application login",
            "Normal web browsing session to external SaaS productivity tools"
        ],
        "mitre": [
            [{"tactic": "None", "technique": "Normal Operations"}],
            [{"tactic": "None", "technique": "Routine Activity"}],
            [{"tactic": "None", "technique": "Authorized Access"}],
            [{"tactic": "None", "technique": "Scheduled Maintenance"}]
        ],
        "tags": [
            "normal", "routine", "benign", "authorized", "scheduled",
            "maintenance", "health_check", "baseline", "compliance",
            "standard_operations", "user_activity", "infrastructure",
            "monitoring", "backup", "patch_management"
        ],
        "tools_phase": {}
    }
}

def generate_playbook_steps(attack_type, severity, tools_dict):
    """Generates structured NIST SP 800-61 Rev 2 5-phase steps with realistic timings."""
    actions = {
        "Identification": [
            f"Triage incoming telemetry alert, confirm IOCs via SIEM and EDR platforms",
            f"Initiate forensic memory snapshot and isolate volatile logs on affected asset",
            f"Validate initial detection indicators and map observed behavior against MITRE framework"
        ],
        "Containment": [
            f"Sever network connectivity, enforce VLAN quarantine and isolate target host",
            f"Block attacking IP addresses, revoke active credentials and invalidate session tokens",
            f"Activate emergency firewall rules and restrict egress communication channels"
        ],
        "Eradication": [
            f"Purge malicious binaries, remove persistence mechanisms and scan with YARA rules",
            f"Deploy emergency vulnerability patches and revoke compromised authentication keys",
            f"Audit affected systems for lateral movement and clean secondary infected components"
        ],
        "Recovery": [
            f"Restore system integrity from verified immutable backup archives",
            f"Validate operational service health and reintroduce asset to production monitoring",
            f"Enforce mandatory password resets and enhanced multi-factor authentication"
        ],
        "Lessons Learned": [
            f"Conduct comprehensive root-cause analysis and compile formal post-incident report",
            f"Update detection signatures, WAF rules, and SIEM correlation alerts",
            f"Review response timeline with stakeholders and refine defense baselines"
        ]
    }
    
    phases = ["Identification", "Containment", "Eradication", "Recovery", "Lessons Learned"]
    steps = []
    
    # Timing multipliers based on severity
    mult = 1.5 if severity == "Critical" else (1.2 if severity == "High" else 1.0)
    base_times = {
        "Identification": random.randint(10, 20),
        "Containment": random.randint(10, 30),
        "Eradication": random.randint(30, 90),
        "Recovery": random.randint(60, 180),
        "Lessons Learned": random.randint(120, 240)
    }
    
    for phase in phases:
        tools = random.sample(tools_dict.get(phase, ["SOC Utilities", "SIEM"]), k=min(2, len(tools_dict.get(phase, ["SOC Utilities"]))))
        step_time = int(base_times[phase] * mult)
        steps.append({
            "phase": phase,
            "action": random.choice(actions[phase]),
            "tools": tools,
            "response_time_min": step_time
        })
    return steps

def generate_dataset(num_records=10000, output_path="playbook_10k.csv"):
    print(f"Generating {num_records} enterprise cybersecurity incident records...")
    
    attack_names = list(THREAT_PROFILES.keys())
    # Weighted distribution: Normal traffic is ~30% to reflect real-world
    # where majority of traffic is benign. Attack types share the remaining 70%.
    weights = [
        0.10, # Ransomware
        0.09, # Data Breach
        0.09, # Phishing
        0.06, # DDoS
        0.07, # Malware
        0.04, # PrivEsc
        0.04, # Cred Dumping
        0.03, # C2
        0.02, # SQLi
        0.02, # Cryptojacking
        0.03, # Insider Threat
        0.02, # Zero Day
        0.02, # Supply Chain
        0.03, # Brute Force
        0.02, # LOLBAS
        0.01, # Backdoor
        0.01, # BEC
        0.01, # Cred Harvesting
        0.01, # Data Leak
        0.28  # Normal (benign traffic - real-world majority)
    ]
    
    records = []
    statuses = ["Resolved", "Resolved", "Resolved", "Contained", "Remediated"]
    
    for i in range(1, num_records + 1):
        incident_id = f"IR-2025-{i:05d}"
        attack = random.choices(attack_names, weights=weights, k=1)[0]
        profile = THREAT_PROFILES[attack]
        
        severity = random.choice(profile["severity"])
        asset = random.choice(profile["assets"])
        source = random.choice(profile["sources"])
        vector = random.choice(profile["vectors"])
        tt = random.choice(profile["mitre"])

        # Normal traffic has no playbook steps or response duration
        if attack == "Normal":
            steps = []
            total_duration = 0
            status = "No Action Required"
        else:
            steps = generate_playbook_steps(attack, severity, profile["tools_phase"])
            total_duration = sum(s["response_time_min"] for s in steps)
            status = random.choice(statuses)
        
        # Tags selection
        tags = random.sample(profile["tags"], k=random.randint(3, len(profile["tags"])))
        
        records.append({
            "incident_id": incident_id,
            "incident_type": attack,
            "target_asset": asset,
            "detection_source": source,
            "initial_vector": vector,
            "tactics_techniques": str(tt),
            "severity": severity,
            "playbook_steps": str(steps),
            "final_status": status,
            "response_duration_total_min": total_duration,
            "tags": str(tags)
        })
        
        if i % 2000 == 0:
            print(f"  Generated {i}/{num_records} rows...")
            
    df = pd.DataFrame(records)
    df.to_csv(output_path, index=False)
    print(f"Successfully generated {len(df)} records saved to '{output_path}'!")
    return df

if __name__ == "__main__":
    generate_dataset(10000, "playbook_10k.csv")
