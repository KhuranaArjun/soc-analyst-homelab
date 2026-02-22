# Setup Guide 02 — Linux Agent with auditd (Ubuntu 22.04 LTS)

This guide documents deploying the Wazuh Agent on `linux-victim` (Ubuntu 22.04 LTS), with auditd configured for maximum visibility into privileged operations and syscall-level events.

---

## Prerequisites

- Ubuntu 22.04 LTS VM with IP `192.168.56.20`
- Wazuh Manager already running at `192.168.56.10`
- Network connectivity between agent and manager (port 1514/TCP)

---

## Step 1 — Install Wazuh Agent

```bash
# Add Wazuh repository
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    | sudo tee /etc/apt/sources.list.d/wazuh.list

sudo apt-get update

# Install the agent (replace WAZUH_MANAGER with your manager IP)
WAZUH_MANAGER="192.168.56.10" \
WAZUH_AGENT_NAME="linux-victim" \
sudo apt-get install -y wazuh-agent

# Enable and start the agent
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

---

## Step 2 — Verify Agent Enrollment

On the **Wazuh Manager**:
```bash
sudo /var/ossec/bin/agent_control -l
```

Expected output:
```
Wazuh agent_control. Available agents:
   ID: 001, Name: linux-victim, IP: 192.168.56.20, Active
```

On the **Linux agent**:
```bash
sudo systemctl status wazuh-agent
# Should show: Active: active (running)

# Check manager connection
sudo /var/ossec/bin/agent_control -i 001
```

---

## Step 3 — Install and Configure auditd

auditd provides syscall-level logging on Linux — essential for detecting privilege escalation, file access, and process execution patterns that sshd/syslog alone cannot capture.

```bash
# Install auditd
sudo apt-get install -y auditd audispd-plugins

# Enable and start
sudo systemctl enable auditd
sudo systemctl start auditd
```

Create the lab audit rules file:

```bash
sudo nano /etc/audit/rules.d/soc-lab.rules
```

```bash
# /etc/audit/rules.d/soc-lab.rules
# SOC Home Lab — Custom auditd rules for Wazuh integration
# Author: Arjun Khurana

# =============================================================================
# DELETE DEFAULT RULES AND SET BUFFER SIZE
# =============================================================================
-D
-b 8192
-f 1   # Failure mode: 1 = printk (log but don't panic)

# =============================================================================
# PRIVILEGE ESCALATION DETECTION
# =============================================================================

# Detect SUID/SGID execution (effective UID = 0, real UID != 0)
# This is the exact signature of SUID binary abuse
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k suid_execution
-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k suid_execution

# Monitor sudo invocations
-w /usr/bin/sudo -p x -k sudo_usage

# =============================================================================
# CREDENTIAL FILE MONITORING
# =============================================================================

# Critical password/shadow file access and modification
-w /etc/passwd -p rwa -k passwd_access
-w /etc/shadow -p rwa -k shadow_access
-w /etc/group -p wa -k group_modify
-w /etc/sudoers -p rwa -k sudoers_access
-w /etc/sudoers.d/ -p rwa -k sudoers_access

# =============================================================================
# PERSISTENCE MECHANISMS
# =============================================================================

# Crontab modifications
-w /etc/cron.d/ -p wa -k cron_modify
-w /etc/cron.daily/ -p wa -k cron_modify
-w /etc/cron.hourly/ -p wa -k cron_modify
-w /etc/crontab -p wa -k cron_modify
-w /var/spool/cron/ -p wa -k cron_modify

# Systemd service creation/modification
-w /etc/systemd/system/ -p wa -k systemd_service
-w /lib/systemd/system/ -p wa -k systemd_service
-w /usr/lib/systemd/system/ -p wa -k systemd_service

# SSH authorized keys modification (potential backdoor)
-w /root/.ssh/ -p wa -k ssh_key_modify
-w /home/ -p wa -k home_ssh_key
# Note: -w on /home/ alone won't recurse — add specific user dirs as needed:
# -w /home/ubuntu/.ssh/ -p wa -k ssh_key_modify

# =============================================================================
# NETWORK CONFIGURATION CHANGES
# =============================================================================

# iptables / nftables changes
-w /sbin/iptables -p x -k firewall_change
-w /sbin/nftables -p x -k firewall_change
-w /etc/iptables/ -p wa -k firewall_config

# Network configuration files
-w /etc/network/ -p wa -k network_config
-w /etc/hosts -p wa -k hosts_modify
-w /etc/resolv.conf -p wa -k dns_config

# =============================================================================
# SUSPICIOUS EXECUTION PATTERNS
# =============================================================================

# Execution from /tmp (common malware dropper location)
-a always,exit -F arch=b64 -S execve -F dir=/tmp -k tmp_exec
-a always,exit -F arch=b32 -S execve -F dir=/tmp -k tmp_exec

# Python/perl/ruby script execution (common for post-exploitation)
-w /usr/bin/python3 -p x -k script_execution
-w /usr/bin/perl -p x -k script_execution
-w /usr/bin/ruby -p x -k script_execution
-w /bin/nc -p x -k netcat_exec
-w /usr/bin/ncat -p x -k netcat_exec

# =============================================================================
# MAKE RULES IMMUTABLE (comment out during development)
# -e 2   # Immutable — requires reboot to change rules
# =============================================================================
```

Load the rules:
```bash
sudo augenrules --load
sudo systemctl restart auditd

# Verify rules loaded
sudo auditctl -l | wc -l    # Should show 30+ rules
```

---

## Step 4 — Configure Wazuh Agent to Read auditd Logs

Edit the agent configuration to ingest auditd:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Add inside `<ossec_config>`:

```xml
<!-- auditd log ingestion -->
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>

<!-- Syslog / auth.log -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/auth.log</location>
</localfile>

<!-- Application logs -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/syslog</location>
</localfile>

<!-- File Integrity Monitoring -->
<syscheck>
  <frequency>300</frequency>
  <alert_new_files>yes</alert_new_files>
  <directories realtime="yes" report_changes="yes">/etc</directories>
  <directories realtime="yes">/usr/bin,/usr/sbin</directories>
</syscheck>
```

Restart the agent:
```bash
sudo systemctl restart wazuh-agent
```

---

## Step 5 — Verify Log Flow

Test that auditd events flow through to Wazuh:

```bash
# Generate a test auditd event (try to read shadow file)
sudo cat /etc/shadow > /dev/null

# Check auditd caught it
sudo ausearch -k shadow_access -ts recent

# Check Wazuh received it
sudo tail -f /var/ossec/logs/alerts/alerts.log | grep shadow
```

You should see a Wazuh alert for the FIM/audit event in the dashboard under **Security Events**.

---

## Troubleshooting

**Wazuh agent connected but no auditd alerts:**
```bash
# Verify auditd is writing logs
ls -la /var/log/audit/audit.log

# Check Wazuh agent is reading the file
sudo /var/ossec/bin/ossec-logtest < /var/log/audit/audit.log | head -50

# Check for errors in agent log
sudo tail -50 /var/ossec/logs/ossec.log | grep error
```

**auditctl rules not persisting after reboot:**
```bash
# Ensure augenrules is used (not auditctl -R)
sudo augenrules --check
sudo augenrules --load
```

---

*Next: [03 — Windows Agent + Sysmon Setup](03-windows-agent-sysmon.md)*
