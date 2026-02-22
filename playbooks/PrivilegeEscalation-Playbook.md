# Incident Response Playbook — Linux Privilege Escalation

**Playbook ID:** PB-002  
**Version:** 1.0  
**Last Updated:** 2025-11-21  
**Author:** Arjun Khurana  
**Trigger Rules:** 100201, 100202, 100203  
**Severity:** High (Level 12) / Critical (Level 15 for 100203)  
**MITRE ATT&CK:** T1548.001 (SUID), T1548.003 (sudo), T1003.008 (/etc/passwd /etc/shadow)  

---

## 1. Overview

This playbook covers detection and response to Linux privilege escalation attempts. Privilege escalation is typically the second step in an attack chain — after initial access (e.g., SSH brute force), attackers attempt to move from low-privilege to root.

---

## 2. Detection Conditions

| Condition | Rule ID | Alert Level |
|---|---|---|
| SUID binary executed by non-root user running as root | 100201 | 12 — High |
| sudo used by non-authorized user | 100202 | 10 — Medium |
| /etc/passwd or /etc/shadow accessed or modified | 100203 | 15 — Critical |

---

## 3. Triage Checklist (5 minutes)

```
□ Identify rule that triggered (100201 / 100202 / 100203)
□ Note the user involved (auid field in auditd alert)
□ Note the effective UID (euid — should be 0 for SUID escalation)
□ Note the executable involved (exe field)
□ Check timestamp — is this recent or historic?

□ Cross-reference with Scenario 01 (SSH brute force):
  → If same source IP brute-forced SSH recently, this is a multi-stage attack

□ Is rule 100203 (shadow access) present?
  → YES: CRITICAL — attacker may have captured password hashes for offline cracking
  → NO: Escalation only, no credential theft yet
```

---

## 4. Containment

```bash
# 1. Identify the affected user's active sessions
sudo who
sudo w
sudo loginctl list-sessions

# 2. Terminate suspicious sessions
sudo loginctl terminate-session <SESSION_ID>
# Or kill all sessions for the user:
sudo pkill -u <USERNAME> -KILL

# 3. Lock the compromised account immediately
sudo passwd -l <USERNAME>
sudo usermod -L <USERNAME>    # Alternative: lock via usermod

# 4. Remove any SUID bits found on non-standard binaries
#    (Run SUID audit — see Investigation section)
#    Example:
sudo chmod u-s /usr/bin/find   # Remove SUID from find

# 5. Block attacker's network connection if IP is known
sudo ufw deny from <ATTACKER_IP> to any
```

---

## 5. Investigation

### 5.1 — Identify All SUID Binaries (compare to baseline)

```bash
# Enumerate all current SUID binaries
find / -perm -4000 -type f 2>/dev/null | sort > /tmp/suid_current.txt

# Compare against known-good baseline (if you have one)
# diff /tmp/suid_baseline.txt /tmp/suid_current.txt

# Flag any unexpected entries (not in standard Ubuntu list):
# Standard Ubuntu 22.04 SUID binaries:
EXPECTED_SUID=(
    "/usr/bin/sudo"
    "/usr/bin/passwd"
    "/usr/bin/chsh"
    "/usr/bin/newgrp"
    "/usr/bin/gpasswd"
    "/usr/bin/su"
    "/usr/lib/openssh/ssh-keysign"
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper"
    "/usr/sbin/pppd"
)

while IFS= read -r suid_bin; do
    found=false
    for expected in "${EXPECTED_SUID[@]}"; do
        [[ "${suid_bin}" == "${expected}" ]] && found=true && break
    done
    [[ "${found}" == false ]] && echo "UNEXPECTED SUID: ${suid_bin}"
done < /tmp/suid_current.txt
```

### 5.2 — Review auditd Logs for Post-Escalation Activity

```bash
# Search for actions by the compromised user after escalation timestamp
sudo ausearch -ua <USERNAME> -ts <ATTACK_TIMESTAMP> | aureport -f

# Look for new account creation
sudo ausearch -k passwd_modify -ts <ATTACK_TIMESTAMP>

# Check for cron job additions (persistence)
sudo ausearch -k cron_modify -ts <ATTACK_TIMESTAMP>

# Check for SSH key additions (backdoor)
sudo ausearch -k ssh_key_modify -ts <ATTACK_TIMESTAMP>
```

### 5.3 — Check for Password Hash Exfiltration

```bash
# If /etc/shadow was accessed, assume hashes are compromised
# Audit who has what password:
sudo cat /etc/shadow | awk -F: '{print $1, $2}' | \
    grep -v '^\s*$' | \
    awk '{if ($2 != "!" && $2 != "*" && $2 != "!!") print $1 " has active password hash"}'

# All accounts with active hashes should have their passwords reset
```

---

## 6. Recovery

```bash
# 1. Remove unexpected SUID bits
find / -perm -4000 -type f 2>/dev/null | while read f; do
    # Remove SUID from anything not in the expected list
    echo "Review: ${f}"
done

# 2. If /etc/shadow accessed — force password reset for ALL users
sudo chage -d 0 <USERNAME>   # Forces password change on next login

# 3. Re-audit sudoers for unauthorized entries
sudo visudo -c                # Syntax check
sudo cat /etc/sudoers
ls -la /etc/sudoers.d/

# 4. Check for any new system accounts added during attack
sudo awk -F: '$3 >= 1000 && $3 < 65534' /etc/passwd

# 5. If rootkit is suspected — boot from known-good media and audit
# (Rootkits can hide their presence from a running compromised system)
```

---

## 7. Escalation Criteria

Escalate to Tier 2 if:
- Rule 100203 fired (/etc/shadow accessed) — assume all passwords compromised
- New root-level accounts were created
- Outbound connections were established from the victim host post-escalation
- Evidence of persistence (new cron jobs, systemd services, SSH keys)
- Attack is part of a multi-stage chain (brute force → escalation → lateral movement)

---

*Reference: [MITRE ATT&CK T1548.001](https://attack.mitre.org/techniques/T1548/001/) | [GTFOBins](https://gtfobins.github.io/)*
