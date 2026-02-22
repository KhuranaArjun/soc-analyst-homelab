# Attack Scenario 03 — Network Reconnaissance with Nmap

**ATT&CK Tactic:** Discovery  
**ATT&CK Technique:** T1046 — Network Service Discovery, T1595.001 — Scanning IP Blocks  
**Attacker VM:** Kali Linux (`192.168.56.40`)  
**Target Subnet:** `192.168.56.0/24` (lab network)  
**Tools Used:** Nmap 7.94  
**Date Simulated:** 2025-11-28  
**Detection Rules Fired:** 100301, 100302  

---

## Objective

Simulate an attacker performing network reconnaissance after gaining access to the lab network. Validate that Wazuh detects scanning activity via both auditd and network-level indicators.

---

## Background — Why Reconnaissance Matters

Reconnaissance is almost always the first step after initial access. An attacker who has compromised one host will scan the internal network to:
- Map live hosts and their services
- Identify attack surface for lateral movement
- Find unpatched or misconfigured services

Detecting recon early gives defenders a critical window to respond before the attacker escalates.

---

## Attack Execution

### Phase 1 — Host Discovery (Ping Sweep)

```bash
# From Kali attacker (192.168.56.40)
nmap -sn 192.168.56.0/24 -oN /tmp/host_discovery.txt
```

Output:
```
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.56.1
Host is up (0.00046s latency).
Nmap scan report for 192.168.56.10
Host is up (0.00091s latency).
Nmap scan report for 192.168.56.20
Host is up (0.00087s latency).
Nmap scan report for 192.168.56.30
Host is up (0.00112s latency).
4 hosts up
```

### Phase 2 — Service Enumeration (SYN Scan)

```bash
# Full port SYN scan with service/version detection on identified hosts
sudo nmap -sS -sV -O -p- 192.168.56.20 -oN /tmp/service_scan.txt
```

Output (truncated):
```
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.6
80/tcp   open  http    Apache httpd 2.4.52
443/tcp  filtered https
3306/tcp filtered mysql
OS: Linux 5.15 - 5.19
```

### Phase 3 — Script Scan (Vulnerability Discovery)

```bash
# NSE script scan targeting the web server
nmap -sC -sV -p 80,443,22 192.168.56.20 --script vuln
```

---

## Detection Results

### Network-Level Detection

Wazuh received Suricata network alerts (if Suricata is deployed alongside the agent) flagging Nmap's distinctive User-Agent and packet patterns:

```
Alert: ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap NSE)
Rule: 2018489
Severity: 2
Src: 192.168.56.40:50293
Dst: 192.168.56.20:80
Proto: TCP
Timestamp: 2025-11-28T11:42:07.221Z
```

### Host-Level Detection via auditd

On the victim host (`192.168.56.20`), auditd captured the burst of connection attempts:

```
type=SYSCALL msg=audit(1732791729.001:2341): syscall=42 (connect) success=no
  exit=-111 a0=3 a1=7fff4a2b1890 a2=10 a3=0 items=0 ppid=1
  pid=0 auid=4294967295 uid=0 gid=0 euid=0 ...
```

Multiple `connect()` syscalls to different ports within milliseconds = textbook port scan signature.

### Wazuh Alerts Generated

#### Alert 1 — Rule 100301: Nmap Scan Detected

| Field | Value |
|---|---|
| Rule ID | **100301** (custom) |
| Rule Description | Network scan tool detected on linux-victim — possible internal recon |
| Level | **8** (Investigate) |
| Source IP | 192.168.56.40 |
| Target | linux-victim (192.168.56.20) |
| MITRE Technique | T1046, T1595.001 |
| Fired at | 2025-11-28 11:42:07 UTC |

#### Alert 2 — Rule 100302: High-Rate Port Scan

| Field | Value |
|---|---|
| Rule ID | **100302** (custom) |
| Rule Description | Port scan detected from 192.168.56.40 — 65535 ports probed |
| Level | **11** (High) |
| Frequency | 65535 ports in ~47s |
| MITRE Technique | T1046 |
| Fired at | 2025-11-28 11:42:54 UTC |

---

## Python Script — Alert Enrichment

After the scan alerts fired, I ran the alert enricher script to add geolocation context (useful for external recon scenarios):

```bash
python3 scripts/python/alert_enricher.py --alert-id 100302 --srcip 192.168.56.40
```

Output:
```json
{
  "alert_id": "100302",
  "srcip": "192.168.56.40",
  "geo": {
    "type": "private_rfc1918",
    "note": "Internal IP — no geolocation lookup needed",
    "risk": "lateral_movement_precursor"
  },
  "asset_lookup": {
    "found": false,
    "note": "IP not registered in asset inventory — unknown host"
  },
  "recommendation": "Isolate 192.168.56.40 from network and investigate — unregistered host performing internal reconnaissance"
}
```

---

## Analyst Notes — Alert Triage

**Initial triage (estimated 5 minutes):**
1. Level 11 alert received → queried source IP against asset database → not registered
2. Reviewed connection log → 65,000+ ports probed to single host in <60 seconds → confirmed automated scan
3. Correlated with Scenario 01 SSH brute force → same source IP (192.168.56.40) → **linked incidents**
4. Escalated to Tier 2 with recommendation to isolate 192.168.56.40

**This is the key analyst skill:** recognising that alerts 100101 (SSH brute force) and 100302 (port scan) from the same IP are part of the same attack chain, not isolated events.

---

## Screenshots

> - `08-nmap-scan-alert.png` — Wazuh alert overview for scan alerts
> - `09-mitre-discovery-tactic.png` — ATT&CK dashboard showing Discovery tactic activated
> - `10-linked-incidents.png` — Same source IP appearing across multiple scenarios

---

## Lessons Learned

- Detecting recon itself is valuable, but the higher-value insight is **correlating the scanner IP with the brute-force IP** — this transforms two separate medium-severity alerts into a high-confidence intrusion narrative
- auditd's syscall-level visibility catches port scanning even without a dedicated IDS — the burst of `connect()` calls to different ports is a clear signature
- For production environments, integrating an IP reputation feed (e.g., AbuseIPDB, VirusTotal) into alert enrichment would quickly flag known-malicious scanners

---

*← Back to [Scenario 02 — Privilege Escalation](../02-privilege-escalation/README.md)*
