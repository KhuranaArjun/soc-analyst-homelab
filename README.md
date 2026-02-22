# 🛡️ SOC Analyst Home Lab — Wazuh SIEM + Attack Simulation

> A fully documented Security Operations Center home lab built with open-source tools. This project demonstrates end-to-end threat detection, custom rule engineering, and incident response workflows on real attack simulations.

![Lab Status](https://img.shields.io/badge/Lab_Status-Active-brightgreen?style=flat-square)
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh_4.9-blue?style=flat-square&logo=wazuh)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-red?style=flat-square)
![Agents](https://img.shields.io/badge/Agents-3_Monitored_Endpoints-orange?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

---

## 📋 Table of Contents

- [Overview & Motivation](#-overview--motivation)
- [Lab Architecture](#-lab-architecture)
- [Tech Stack](#-tech-stack)
- [Setup Guides](#-setup-guides)
- [Attack Scenarios & Detection Results](#-attack-scenarios--detection-results)
- [Custom Detection Rules](#-custom-detection-rules)
- [Automation Scripts](#-automation-scripts)
- [Incident Response Playbooks](#-incident-response-playbooks)
- [Sigma Rules](#-sigma-rules)
- [Key Takeaways & Lessons Learned](#-key-takeaways--lessons-learned)

---

## 🎯 Overview & Motivation

As an M.Sc. Cybersecurity student, I built this lab to bridge the gap between academic security theory and the hands-on, practical skills that real SOC environments demand. The lab replicates a small enterprise network with a central SIEM, Linux and Windows endpoints, and a dedicated attacker machine — allowing me to simulate, detect, and respond to real attack techniques mapped to the [MITRE ATT&CK framework](https://attack.mitre.org/).

**What this lab demonstrates:**
- Deploying and configuring a production-grade open-source SIEM (Wazuh 4.9)
- Writing custom detection rules beyond out-of-the-box defaults
- Executing and detecting attack techniques: SSH brute force, privilege escalation, reconnaissance
- Building Python automation for alert enrichment and log parsing
- Documenting IR playbooks for repeatable incident response
- Translating detections into portable Sigma rules for cross-platform use

**Why Wazuh?** It's used by real SOC teams worldwide, integrates natively with MITRE ATT&CK, supports both HIDS and network monitoring, and is the open-source equivalent of commercial SIEM tools like Splunk or Microsoft Sentinel.

---

## 🏗️ Lab Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        HOST MACHINE                                  │
│                   VirtualBox / VMware Workstation                    │
│                                                                      │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │              HOST-ONLY NETWORK  192.168.56.0/24              │   │
│  │                                                              │   │
│  │  ┌─────────────────────┐    ┌──────────────────────────┐    │   │
│  │  │  Wazuh Manager +    │    │   Ubuntu 22.04 LTS       │    │   │
│  │  │  Dashboard          │◄───│   Victim / Linux Agent   │    │   │
│  │  │  Ubuntu 22.04 LTS   │    │   Wazuh Agent + auditd   │    │   │
│  │  │  192.168.56.10      │    │   192.168.56.20          │    │   │
│  │  └──────────┬──────────┘    └──────────────────────────┘    │   │
│  │             │                                                │   │
│  │             │               ┌──────────────────────────┐    │   │
│  │             └───────────────│   Windows 10 Pro         │    │   │
│  │                             │   Wazuh Agent + Sysmon   │    │   │
│  │                             │   192.168.56.30          │    │   │
│  │                             └──────────────────────────┘    │   │
│  │                                                              │   │
│  │  ┌─────────────────────┐                                     │   │
│  │  │  Kali Linux 2024.1  │ ─── ─── ─── Attack Traffic ───►   │   │
│  │  │  Attacker Machine   │                                     │   │
│  │  │  192.168.56.40      │                                     │   │
│  │  └─────────────────────┘                                     │   │
│  └──────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘

Log Flow:  Agent ──► Wazuh Manager (port 1514) ──► Indexer ──► Dashboard
```

### VM Specifications

| VM | OS | RAM | CPU | Role |
|---|---|---|---|---|
| `wazuh-manager` | Ubuntu 22.04 LTS | 4 GB | 2 cores | SIEM — Wazuh Manager + Indexer + Dashboard |
| `linux-victim` | Ubuntu 22.04 LTS | 2 GB | 1 core | Monitored endpoint — Wazuh Agent + auditd |
| `win-victim` | Windows 10 Pro | 4 GB | 2 cores | Monitored endpoint — Wazuh Agent + Sysmon |
| `kali-attacker` | Kali Linux 2024.1 | 2 GB | 1 core | Attack simulation — Hydra, Nmap, Metasploit |

---

## 🔧 Tech Stack

| Component | Tool | Version | Purpose |
|---|---|---|---|
| SIEM | Wazuh | 4.9 | Central log collection, correlation, alerting |
| Endpoint Detection | Wazuh Agent | 4.9 | Agent-based host monitoring |
| Windows Logging | Sysmon | 15.x | Enhanced process, network, registry events |
| Linux Auditing | auditd | 3.x | Syscall-level audit logging |
| Attack Simulation | Hydra | 9.5 | SSH/RDP brute-force simulation |
| Network Recon | Nmap | 7.x | Port scanning and OS fingerprinting |
| Automation | Python | 3.11 | Alert enrichment, log parsing, reporting |
| Shell Scripts | Bash | 5.x | Setup automation and active response |
| Rule Language | Wazuh XML + Sigma | - | Detection engineering |

---

## 📖 Setup Guides

Step-by-step installation and configuration docs are in the [`docs/setup/`](docs/setup/) folder:

1. [`01-wazuh-manager-install.md`](docs/setup/01-wazuh-manager-install.md) — Deploy Wazuh Manager + Dashboard on Ubuntu 22.04
2. [`02-linux-agent-setup.md`](docs/setup/02-linux-agent-setup.md) — Configure Linux agent with auditd rules
3. [`03-windows-agent-sysmon.md`](docs/setup/03-windows-agent-sysmon.md) — Deploy Wazuh agent + Sysmon on Windows 10
4. [`04-network-configuration.md`](docs/setup/04-network-configuration.md) — VirtualBox host-only network setup
5. [`05-custom-rules-deployment.md`](docs/setup/05-custom-rules-deployment.md) — Loading and testing custom Wazuh rules

---

## ⚔️ Attack Scenarios & Detection Results

Three complete attack scenarios are documented end-to-end, from execution through Wazuh alert analysis.

| Scenario | ATT&CK Tactic | Technique | Detection Rule IDs | Writeup |
|---|---|---|---|---|
| SSH Brute Force | Credential Access | T1110.001 | 5710, 5712, 100101 | [📄 Writeup](attack-scenarios/01-ssh-brute-force/README.md) |
| Linux Privilege Escalation | Privilege Escalation | T1548.001 | 5402, 100201, 100202 | [📄 Writeup](attack-scenarios/02-privilege-escalation/README.md) |
| Web Reconnaissance (Nmap) | Discovery | T1046, T1595 | 100301, 100302 | [📄 Writeup](attack-scenarios/03-web-recon/README.md) |

---

## 🔍 Custom Detection Rules

All custom rules live in [`rules/local_rules.xml`](rules/local_rules.xml). Each rule is commented with the ATT&CK mapping, detection logic, and tuning notes.

**Rules written:**

| Rule ID | Description | Level | ATT&CK |
|---|---|---|---|
| 100101 | SSH brute force — high frequency threshold | 12 | T1110.001 |
| 100102 | SSH brute force with geolocation anomaly | 14 | T1110.001 |
| 100201 | SUID binary execution (privilege escalation) | 12 | T1548.001 |
| 100202 | Suspicious sudo usage by non-admin user | 10 | T1548.003 |
| 100301 | Nmap SYN scan detected via auditd | 8 | T1046 |
| 100302 | Port scan from internal host — lateral movement signal | 11 | T1046 |
| 100401 | File integrity violation in /etc/passwd or /etc/shadow | 15 | T1003.008 |
| 100402 | New crontab entry added by non-root user | 10 | T1053.003 |

---

## 🤖 Automation Scripts

| Script | Language | Description |
|---|---|---|
| [`alert_enricher.py`](scripts/python/alert_enricher.py) | Python | Reads Wazuh alerts JSON, enriches with IP geolocation via ip-api |
| [`log_parser.py`](scripts/python/log_parser.py) | Python | Parses `/var/ossec/logs/alerts/alerts.log` into structured CSV |
| [`daily_report.py`](scripts/python/daily_report.py) | Python | Generates a daily HTML summary of top rules fired, top source IPs |
| [`active_response_block.sh`](scripts/bash/active_response_block.sh) | Bash | Wazuh active response script — blocks attacker IP via iptables |
| [`agent_health_check.sh`](scripts/bash/agent_health_check.sh) | Bash | Checks all Wazuh agent connectivity and reports disconnected agents |

---

## 📋 Incident Response Playbooks

Structured playbooks for the three attack scenarios — these mirror real SOC runbook format:

- [`playbooks/SSH-BruteForce-Playbook.md`](playbooks/SSH-BruteForce-Playbook.md)
- [`playbooks/PrivilegeEscalation-Playbook.md`](playbooks/PrivilegeEscalation-Playbook.md)
- [`playbooks/Recon-Sweep-Playbook.md`](playbooks/Recon-Sweep-Playbook.md)

---

## 🔄 Sigma Rules

Sigma is a generic SIEM-agnostic rule format. The Sigma rules in [`sigma-rules/`](sigma-rules/) are portable translations of the custom Wazuh detections — they can be converted to Splunk SPL, Elastic ESQL, or Microsoft Sentinel KQL.

---

## 📝 Key Takeaways & Lessons Learned

**What worked well:**
- Wazuh's built-in MITRE ATT&CK mapping made it straightforward to correlate alerts with real adversary techniques
- Writing custom rules with `frequency` + `timeframe` attributes gave much more signal than individual event rules
- auditd on Linux provides extremely granular syscall logging — essential for catching privilege escalation

**Challenges & how I solved them:**
- Wazuh indexer ran out of disk on day 3 — fixed by implementing proper index lifecycle management (ILM) policies
- Windows agent timestamp skew caused false alert ordering — resolved by syncing NTP on all VMs
- Hydra brute-force generated ~3,000 alerts in 2 minutes — tuned rule thresholds to reduce noise while keeping true positive rate high

**If I rebuild this:**
- Add TheHive for proper case management and alert ticketing
- Integrate VirusTotal API for file hash lookups on FIM alerts
- Deploy Suricata for network-level detection alongside host-based Wazuh agents

---

## 📁 Repository Structure

```
soc-analyst-homelab/
├── README.md                          ← You are here
├── docs/
│   ├── setup/
│   │   ├── 01-wazuh-manager-install.md
│   │   ├── 02-linux-agent-setup.md
│   │   ├── 03-windows-agent-sysmon.md
│   │   ├── 04-network-configuration.md
│   │   └── 05-custom-rules-deployment.md
│   └── architecture/
│       └── lab-diagram.md
├── rules/
│   └── local_rules.xml                ← All custom Wazuh rules
├── scripts/
│   ├── python/
│   │   ├── alert_enricher.py
│   │   ├── log_parser.py
│   │   └── daily_report.py
│   └── bash/
│       ├── active_response_block.sh
│       └── agent_health_check.sh
├── attack-scenarios/
│   ├── 01-ssh-brute-force/
│   │   └── README.md
│   ├── 02-privilege-escalation/
│   │   └── README.md
│   └── 03-web-recon/
│       └── README.md
├── playbooks/
│   ├── SSH-BruteForce-Playbook.md
│   ├── PrivilegeEscalation-Playbook.md
│   └── Recon-Sweep-Playbook.md
├── sigma-rules/
│   ├── ssh_brute_force.yml
│   ├── linux_priv_esc_suid.yml
│   └── internal_port_scan.yml
└── screenshots/
    └── [Wazuh dashboard alert screenshots]
```

---

## 📌 References

- [Wazuh 4.9 Documentation](https://documentation.wazuh.com/current/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Sigma Rules Project](https://github.com/SigmaHQ/sigma)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)

---

<div align="center">
  <sub>Built by <a href="https://linkedin.com/in/khuranaarjun">Arjun Khurana</a> — M.Sc. Cybersecurity, University of Passau</sub>
</div>
