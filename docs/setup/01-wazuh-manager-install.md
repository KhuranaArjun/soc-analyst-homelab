# Setup Guide 01 — Wazuh Manager Installation (Ubuntu 22.04 LTS)

This guide documents the exact steps used to deploy the Wazuh Manager, Indexer, and Dashboard on the `wazuh-manager` VM (Ubuntu 22.04 LTS, 4GB RAM, 2 vCPU).

---

## Prerequisites

- Ubuntu 22.04 LTS server with at least 4 GB RAM and 30 GB disk
- Root or sudo access
- Internet connectivity (for package downloads)
- Static IP configured: `192.168.56.10`

---

## Step 1 — System Preparation

```bash
# Update package lists and upgrade all packages
sudo apt-get update && sudo apt-get upgrade -y

# Install required dependencies
sudo apt-get install -y curl apt-transport-https gnupg2

# Set a proper hostname
sudo hostnamectl set-hostname wazuh-manager
echo "192.168.56.10 wazuh-manager" | sudo tee -a /etc/hosts
```

---

## Step 2 — Install Wazuh (All-in-One via Assistant Script)

Wazuh provides an installation assistant that deploys all three components (Manager, Indexer, Dashboard) in one pass.

```bash
# Download the Wazuh installation assistant
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh

# Download the configuration file
curl -sO https://packages.wazuh.com/4.9/config.yml
```

Edit `config.yml` to match the lab setup:

```yaml
# config.yml
nodes:
  indexer:
    - name: node-1
      ip: "192.168.56.10"
  server:
    - name: wazuh-1
      ip: "192.168.56.10"
  dashboard:
    - name: dashboard
      ip: "192.168.56.10"
```

Run the installation:

```bash
# Generate certificates first
sudo bash wazuh-install.sh --generate-config-files

# Install Wazuh Indexer
sudo bash wazuh-install.sh --wazuh-indexer node-1

# Start the Wazuh Indexer cluster
sudo bash wazuh-install.sh --start-cluster

# Install Wazuh Server (Manager + Filebeat)
sudo bash wazuh-install.sh --wazuh-server wazuh-1

# Install Wazuh Dashboard
sudo bash wazuh-install.sh --wazuh-dashboard dashboard
```

**Important:** The script outputs credentials at the end. Save them:
```
INFO: You can access the web interface https://192.168.56.10
    User: admin
    Password: <GENERATED_PASSWORD>
```

---

## Step 3 — Verify Services

```bash
# Check all three Wazuh services are running
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-dashboard

# Check the manager is listening for agents
sudo ss -tlnp | grep 1514    # Agent registration port
sudo ss -tlnp | grep 1515    # Agent enrollment port
sudo ss -tlnp | grep 55000   # Wazuh API
```

Expected output for each service: `Active: active (running)`

---

## Step 4 — Access the Dashboard

Open a browser on the host machine and navigate to:

```
https://192.168.56.10
```

Accept the self-signed certificate warning. Log in with the admin credentials saved in Step 2.

**Initial dashboard checks:**
- Menu → Server management → Summary → should show the manager as active
- Menu → Agents → no agents enrolled yet (we'll add them in guides 02 and 03)

---

## Step 5 — Configure Wazuh Manager for the Lab

Edit the main configuration file to tune settings for the lab:

```bash
sudo nano /var/ossec/etc/ossec.conf
```

Key sections to modify:

```xml
<ossec_config>
  <global>
    <email_notification>no</email_notification>
    <logall>yes</logall>        <!-- Log all events, not just alerts — useful for lab -->
    <logall_json>yes</logall_json>
    <alerts_log>yes</alerts_log>
  </global>

  <!-- Tune alert threshold: only show alerts Level 3 and above in dashboard -->
  <alerts>
    <log_alert_level>3</log_alert_level>
    <email_alert_level>12</email_alert_level>
  </alerts>

  <!-- File Integrity Monitoring — monitor critical system directories -->
  <syscheck>
    <frequency>300</frequency>     <!-- Scan every 5 minutes -->
    <alert_new_files>yes</alert_new_files>
    <directories realtime="yes" report_changes="yes">/etc</directories>
    <directories realtime="yes">/usr/bin,/usr/sbin</directories>
    <directories realtime="yes">/bin,/sbin</directories>
    <!-- Ignore frequently-changing files to reduce noise -->
    <ignore>/etc/mtab</ignore>
    <ignore>/etc/mnttab</ignore>
    <ignore>/etc/hosts.deny</ignore>
  </syscheck>

</ossec_config>
```

Restart the manager after changes:
```bash
sudo systemctl restart wazuh-manager
```

---

## Step 6 — Load Custom Detection Rules

```bash
# Copy the custom rules from this repo
sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml

# Test rules syntax before loading
sudo /var/ossec/bin/wazuh-logtest

# Restart manager to load rules
sudo systemctl restart wazuh-manager

# Verify rules loaded without errors
sudo grep -i "error\|warning" /var/ossec/logs/ossec.log | tail -20
```

---

## Troubleshooting

**Dashboard not loading:**
```bash
sudo systemctl status wazuh-dashboard
sudo journalctl -u wazuh-dashboard -n 50
```

**Indexer out of disk / red cluster health:**
```bash
# Check disk usage
df -h /var/lib/wazuh-indexer/

# Set index lifecycle to delete old shards
curl -X PUT "https://localhost:9200/_cluster/settings" \
  -u admin:<PASSWORD> --insecure \
  -H 'Content-Type: application/json' \
  -d '{"persistent":{"cluster.routing.allocation.disk.watermark.low":"85%","cluster.routing.allocation.disk.watermark.high":"90%"}}'
```

**Agent not connecting:**
```bash
# On manager: check agent status
sudo /var/ossec/bin/agent_control -l

# Check firewall — port 1514 must be open
sudo ufw allow 1514/tcp
sudo ufw allow 1515/tcp
```

---

*Next: [02 — Linux Agent Setup with auditd](02-linux-agent-setup.md)*
