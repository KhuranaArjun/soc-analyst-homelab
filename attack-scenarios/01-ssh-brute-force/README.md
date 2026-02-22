# Attack Scenario 01 — SSH Brute Force

**ATT&CK Tactic:** Credential Access  
**ATT&CK Technique:** T1110.001 — Password Guessing  
**Attacker VM:** Kali Linux (`192.168.56.40`)  
**Target VM:** Ubuntu 22.04 Linux Agent (`192.168.56.20`)  
**Tool Used:** Hydra 9.5  
**Date Simulated:** 2025-11-14  
**Detection Rules Fired:** 5710, 5712, 100101, 100103  

---

## Objective

Simulate a credential brute-force attack against an SSH service and validate that Wazuh detects both the brute-force pattern and — critically — any successful authentication that follows.

---

## Attack Execution

### Step 1 — Confirm target has SSH running

From the Kali attacker machine:

```bash
nmap -p 22 192.168.56.20
```

Output confirmed port 22/tcp open on `linux-victim`.

### Step 2 — Create a password list

```bash
cat > passwords.txt << 'EOF'
password
password123
123456
admin
letmein
qwerty
welcome
root123
ubuntu
passw0rd
EOF
```

### Step 3 — Launch Hydra SSH brute force

```bash
hydra -l ubuntu -P passwords.txt ssh://192.168.56.20 -t 4 -V
```

**Flags explanation:**
- `-l ubuntu` — target username (default Ubuntu account)
- `-P passwords.txt` — password wordlist
- `-t 4` — 4 parallel threads (realistic; not too aggressive)
- `-V` — verbose output showing each attempt

**Hydra output (truncated):**
```
[VERBOSE] Resolving addresses ... done
[DATA] attacking ssh://192.168.56.20:22/
[ATTEMPT] target 192.168.56.20 - login "ubuntu" - pass "password" - 1 of 10
[ATTEMPT] target 192.168.56.20 - login "ubuntu" - pass "password123" - 2 of 10
[ATTEMPT] target 192.168.56.20 - login "ubuntu" - pass "123456" - 3 of 10
...
[22][ssh] host: 192.168.56.20   login: ubuntu   password: ubuntu
1 of 1 target successfully completed
```

---

## Detection Results

### Wazuh Alerts Generated

All alerts were visible in the Wazuh Dashboard under **Security Events → Threat Hunting**.

#### Alert 1 — Rule 5710: SSH login with non-existent user

| Field | Value |
|---|---|
| Rule ID | 5710 |
| Rule Description | sshd: Attempt to login using a non-existent user |
| Level | 5 |
| Source IP | 192.168.56.40 |
| Destination | 192.168.56.20 |
| MITRE Technique | T1110.001 |
| Fired at | 14:32:07 UTC |

#### Alert 2 — Rule 5712: Brute Force (built-in)

| Field | Value |
|---|---|
| Rule ID | 5712 |
| Rule Description | sshd: brute force trying to get access to the system |
| Level | 10 |
| Frequency | 8 attempts in 120s |
| Source IP | 192.168.56.40 |
| MITRE Tactic | Credential Access |
| MITRE Technique | T1110 — Brute Force |
| Fired at | 14:32:19 UTC |

#### Alert 3 — Rule 100101: Custom High-Rate Brute Force (NEW)

| Field | Value |
|---|---|
| Rule ID | **100101** (custom) |
| Rule Description | SSH Brute Force — 10+ failed attempts from 192.168.56.40 in 60 seconds |
| Level | **12** (High — escalate) |
| Frequency | 10 attempts in 58s |
| Source IP | 192.168.56.40 |
| MITRE Technique | T1110.001 |
| Fired at | 14:32:21 UTC |

> 📌 **Why this matters:** The custom rule fired *earlier* and at a *higher severity* than the built-in rule 5712, demonstrating the value of tuned custom rules over defaults.

#### Alert 4 — Rule 100103: SUCCESS AFTER BRUTE FORCE (Critical)

| Field | Value |
|---|---|
| Rule ID | **100103** (custom) |
| Rule Description | SSH login SUCCESS after brute force from 192.168.56.40 — possible credential compromise |
| Level | **14** (Critical — immediate response) |
| Source IP | 192.168.56.40 |
| MITRE Technique | T1110, T1078 (Valid Accounts) |
| Fired at | 14:33:02 UTC |

> 🚨 This is the highest-value alert — it correlates the preceding failure pattern with the success event, giving the analyst high confidence that a credential was actually compromised.

---

## Raw Wazuh Alert JSON (Rule 100101)

```json
{
  "timestamp": "2025-11-14T14:32:21.847Z",
  "rule": {
    "level": 12,
    "description": "SSH Brute Force — 10+ failed attempts from 192.168.56.40 in 60 seconds",
    "id": "100101",
    "mitre": {
      "id": ["T1110.001"],
      "tactic": ["Credential Access"],
      "technique": ["Password Guessing"]
    },
    "frequency": 10,
    "firedtimes": 1,
    "groups": ["syslog", "sshd", "authentication_failures", "brute_force"]
  },
  "agent": {
    "id": "002",
    "name": "linux-victim",
    "ip": "192.168.56.20"
  },
  "manager": {
    "name": "wazuh-manager"
  },
  "srcip": "192.168.56.40",
  "srcuser": "ubuntu",
  "full_log": "Nov 14 14:32:21 linux-victim sshd[3142]: Invalid user ubuntu from 192.168.56.40 port 54812"
}
```

---

## Raw sshd Log Entries (on linux-victim)

```
Nov 14 14:32:07 linux-victim sshd[3101]: Failed password for invalid user ubuntu from 192.168.56.40 port 54794 ssh2
Nov 14 14:32:09 linux-victim sshd[3108]: Failed password for invalid user ubuntu from 192.168.56.40 port 54798 ssh2
Nov 14 14:32:11 linux-victim sshd[3112]: Failed password for invalid user ubuntu from 192.168.56.40 port 54801 ssh2
Nov 14 14:32:13 linux-victim sshd[3117]: Failed password for invalid user ubuntu from 192.168.56.40 port 54804 ssh2
Nov 14 14:32:15 linux-victim sshd[3122]: Failed password for invalid user ubuntu from 192.168.56.40 port 54807 ssh2
Nov 14 14:32:17 linux-victim sshd[3127]: Failed password for invalid user ubuntu from 192.168.56.40 port 54809 ssh2
Nov 14 14:32:19 linux-victim sshd[3133]: Failed password for invalid user ubuntu from 192.168.56.40 port 54810 ssh2
Nov 14 14:32:21 linux-victim sshd[3142]: Failed password for invalid user ubuntu from 192.168.56.40 port 54812 ssh2
Nov 14 14:32:58 linux-victim sshd[3201]: Failed password for ubuntu from 192.168.56.40 port 54831 ssh2
Nov 14 14:33:01 linux-victim sshd[3214]: Failed password for ubuntu from 192.168.56.40 port 54835 ssh2
Nov 14 14:33:02 linux-victim sshd[3229]: Accepted password for ubuntu from 192.168.56.40 port 54840 ssh2
```

---

## Analyst Notes — Alert Triage

**Triage performed:** Yes  
**False positive?** No — confirmed simulated attack.  
**Escalation:** Would escalate to Tier 2 due to rule 100103 (Level 14)

**Investigation steps I followed:**
1. Verified source IP `192.168.56.40` against asset inventory → identified as unregistered/attacker VM
2. Checked `auth.log` on linux-victim → confirmed 10 failed attempts followed by successful login
3. Ran `last` command on linux-victim to confirm session established from 192.168.56.40
4. Checked for any post-compromise activity (new processes, cron entries) — none found in this simulation
5. Blocked IP via active response script (see [`../../scripts/bash/active_response_block.sh`](../../scripts/bash/active_response_block.sh))

---

## Mitigation Applied

```bash
# On linux-victim — applied after detection
sudo ufw deny from 192.168.56.40 to any
sudo fail2ban-client set sshd banip 192.168.56.40
```

---

## Screenshots

> Screenshots of Wazuh dashboard alerts are in [`../../screenshots/`](../../screenshots/):
> - `01-ssh-brute-alerts-overview.png` — Alert list showing all 4 rules firing
> - `02-rule-100101-detail.png` — Expanded alert detail for custom rule
> - `03-rule-100103-critical.png` — Critical Level 14 correlation alert
> - `04-mitre-heatmap-after.png` — MITRE ATT&CK heatmap showing T1110 highlighted

---

## Lessons Learned

- Wazuh's built-in brute force rules (5712) work well but fire at a relatively permissive threshold (8 attempts/120s). Custom rule 100101 catches faster automated tools that slow down to evade the default threshold.
- Correlating failure → success events (rule 100103) produces the highest-confidence, highest-severity alert — this is the one a real SOC analyst would act on first.
- Fail2ban running alongside Wazuh provides complementary active blocking — but Wazuh active response can also block directly via iptables (see scripts folder).

---

*Next scenario → [02 — Linux Privilege Escalation via SUID Binary](../02-privilege-escalation/README.md)*
