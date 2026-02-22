# Incident Response Playbook — SSH Brute Force Attack

**Playbook ID:** PB-001  
**Version:** 1.2  
**Last Updated:** 2025-11-14  
**Author:** Arjun Khurana  
**Trigger Rules:** 100101, 100102, 100103, 5712  
**Severity:** High (Level 12) / Critical (Level 14 for 100103)  
**MITRE ATT&CK:** T1110.001 — Password Guessing  

---

## 1. Overview

This playbook defines the detection, triage, containment, and recovery steps for SSH brute force attacks detected by the Wazuh SIEM. It is designed for a Tier 1 SOC analyst and should take **< 15 minutes** to complete initial triage.

**What is SSH brute force?**  
An attacker systematically tries many username/password combinations against an SSH service hoping to find valid credentials. Once successful, they gain shell access to the system.

---

## 2. Detection Conditions

| Condition | Rule ID | Alert Level |
|---|---|---|
| 10+ SSH failures from same IP in 60s | 100101 | 12 — High |
| Same as above, external (non-RFC1918) IP | 100102 | 14 — Critical |
| SSH success after brute force pattern | 100103 | 14 — Critical |
| 8+ failures in 120s (Wazuh default) | 5712 | 10 — Medium |

---

## 3. Triage Checklist

**Time target: 5 minutes**

### Step 1 — Identify the Alert

```
□ Note the rule ID that triggered (100101 / 100102 / 100103 / 5712)
□ Note the source IP (srcip field)
□ Note the target hostname/agent (agent.name)
□ Note the username being attacked (srcuser)
□ Note timestamp of first and most recent alert
```

### Step 2 — Assess Severity

```
□ Is rule 100103 (success after brute force) present?
  → YES: CRITICAL — treat as active intrusion, escalate immediately
  → NO:  Continue triage

□ Is source IP external (not 10.x, 172.16-31.x, 192.168.x)?
  → YES: Higher risk — apply rule 100102 check
  → NO:  Internal source — investigate for insider threat or compromised internal host

□ Is the targeted username a valid system account?
  → Check: getent passwd <username> on the affected host
```

### Step 3 — Cross-Reference

```
□ Search Wazuh for other alerts from the same source IP (srcip filter)
□ Check if the same IP appears in any successful login logs (rule 5715)
□ Query asset inventory for source IP — is it a known/authorized host?
□ Check threat intelligence (if AbuseIPDB or VirusTotal integrated):
    python3 scripts/python/alert_enricher.py --srcip <IP>
```

---

## 4. Containment

### Immediate Containment (< 2 minutes after rule 100103 fires)

**Option A — Automated (Wazuh Active Response)**
Active response should have already triggered for rules 100101/100102.
Verify the block is in place:
```bash
sudo iptables -L WAZUH_AR_BLOCK -n | grep <ATTACKER_IP>
```

**Option B — Manual block**
```bash
# On the affected host
sudo ufw deny from <ATTACKER_IP> to any
sudo ufw reload

# Verify
sudo ufw status | grep <ATTACKER_IP>
```

**Option C — Network-level block (if firewall is available)**
```bash
# Block at perimeter — prevents further scanning/brute force from same IP
# (Replace with your firewall management command)
sudo iptables -I INPUT -s <ATTACKER_IP> -j DROP
```

### If Rule 100103 Fired (Successful Compromise)

```
□ IMMEDIATELY: Disable the compromised account
    sudo passwd -l <USERNAME>

□ Kill any active sessions from the attacker IP
    sudo pkill -u <USERNAME>
    # OR specifically kill sessions from attacker IP:
    sudo who | grep <ATTACKER_IP>
    sudo kill -HUP <PID_OF_SESSION>

□ Force re-authentication for all active SSH sessions
    sudo systemctl restart sshd    ← CAUTION: drops all active sessions including yours
```

---

## 5. Investigation (Post-Containment)

**Time target: 20 minutes**

### 5.1 — Determine Scope of Compromise

```bash
# Check for new accounts created (if attacker escalated)
sudo lastlog | grep -v "Never"
sudo cat /etc/passwd | grep -E ':[0-9]{4}:' | sort -t: -k3 -n | tail -20

# Check auth.log for post-compromise activity
sudo grep -E "(Accepted|session opened)" /var/log/auth.log | grep <ATTACKER_IP>

# Review bash history for compromised user
sudo cat /home/<USERNAME>/.bash_history
sudo cat /root/.bash_history  # If root was accessed

# Check for new cron jobs (persistence)
sudo crontab -l -u <USERNAME>
ls -la /etc/cron.d/ /etc/cron.hourly/ /var/spool/cron/

# Check for new SUID binaries (privilege escalation prep)
find / -perm -4000 -type f -newer /var/log/auth.log 2>/dev/null

# Check open network connections at time of incident
sudo ss -tnp | grep ESTABLISHED
sudo netstat -an | grep ESTABLISHED
```

### 5.2 — Timeline Reconstruction

```bash
# Export Wazuh alerts for the affected host around the incident time
# Use log_parser.py to extract and sort:
python3 scripts/python/log_parser.py \
    --input /var/ossec/logs/alerts/alerts.json \
    --output incident_timeline.csv \
    --level-min 7 \
    --summary

# Review auth.log with timestamps
sudo journalctl -u ssh --since "2025-11-14 14:00:00" --until "2025-11-14 15:00:00"
```

---

## 6. Recovery

```
□ If compromise confirmed:
    □ Change ALL passwords on the affected system (not just the compromised user)
    □ Rotate SSH keys for all users
    □ Review /etc/sudoers for unauthorized entries
    □ Restore system from clean snapshot if rootkit suspected

□ Harden SSH configuration:
    # /etc/ssh/sshd_config
    PasswordAuthentication no          # Disable password auth — require keys only
    PermitRootLogin no                 # Disable direct root login
    MaxAuthTries 3                     # Reduce brute force window
    LoginGraceTime 30                  # Reduce connection timeout
    AllowUsers <specific_users>        # Whitelist authorized users only

□ Apply changes and restart:
    sudo systemctl restart sshd

□ Verify fail2ban is running and configured:
    sudo systemctl status fail2ban
    sudo fail2ban-client status sshd
```

---

## 7. Post-Incident Actions

```
□ Document the incident timeline in the case management system (TheHive / JIRA)
□ Update the IP blocklist with attacker source IPs
□ If external attack: report to AbuseIPDB (https://www.abuseipdb.com/report)
□ Review Wazuh rule thresholds — did they fire at the right time?
□ Brief team on attack pattern and detection outcome
□ Update this playbook if new TTPs were observed
```

---

## 8. Escalation Criteria

Escalate to Tier 2 / Incident Commander if **any** of the following are true:

- Rule 100103 fired (SSH success after brute force)
- Attacker IP matches a known APT group in threat intelligence feeds
- Post-compromise activity detected (new accounts, cron jobs, outbound connections)
- Multiple hosts being targeted simultaneously (distributed brute force)
- Attack targets a critical asset (database server, domain controller, SIEM itself)

---

## 9. Evidence Collection

Before any remediation, collect evidence:

```bash
# Snapshot auth.log
sudo cp /var/log/auth.log /tmp/evidence_auth_$(date +%Y%m%d_%H%M%S).log

# Export Wazuh alert JSON for the time window
# (Wazuh Dashboard → Security Events → Export)

# Capture current network connections
sudo ss -tnp > /tmp/evidence_netstat_$(date +%Y%m%d_%H%M%S).txt

# Hash all evidence files
md5sum /tmp/evidence_* > /tmp/evidence_hashes.txt
sha256sum /tmp/evidence_* >> /tmp/evidence_hashes.txt
```

---

*Reference: [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/) | [Wazuh Brute Force Detection POC](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)*
