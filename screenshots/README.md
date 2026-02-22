# Screenshots

This folder contains Wazuh Dashboard screenshots captured during attack simulation and detection.

## What's Here (to be added when you implement the lab)

| File | Description |
|------|-------------|
| `01-ssh-brute-alerts-overview.png` | Wazuh Security Events view showing all 4 rules firing during SSH brute force |
| `02-rule-100101-detail.png` | Expanded alert detail for custom rule 100101 — shows MITRE T1110.001 mapping |
| `03-rule-100103-critical.png` | Critical Level 14 alert — success-after-brute-force correlation |
| `04-mitre-heatmap-after.png` | MITRE ATT&CK heatmap with T1110 (Credential Access) highlighted |
| `05-privesc-auditd-alert.png` | Wazuh alert for SUID privilege escalation (rule 100201) |
| `06-shadow-access-fim.png` | FIM alert triggered by /etc/shadow access |
| `07-mitre-heatmap-t1548.png` | MITRE ATT&CK matrix with T1548 (Privilege Escalation) highlighted |
| `08-nmap-scan-alert.png` | Wazuh alert for Nmap port scan detection |
| `09-mitre-discovery-tactic.png` | ATT&CK dashboard showing Discovery tactic activated |
| `10-linked-incidents.png` | Same source IP appearing across SSH brute force + port scan alerts |
| `11-dashboard-overview.png` | Wazuh Dashboard home page with all agents active and recent alerts |
| `12-agent-list.png` | Agents overview — 3 monitored endpoints all active |
| `13-fim-monitoring.png` | File Integrity Monitoring events for /etc/ directory |
| `14-active-response-log.png` | Active response log showing attacker IP auto-blocked |

## How to Capture These Screenshots

When you implement the lab:

1. Run each attack scenario following the README in `attack-scenarios/`
2. Open Wazuh Dashboard at `https://192.168.56.10`
3. Navigate to **Security Events → Threat Hunting**
4. Filter by the rule IDs listed in each scenario
5. Screenshot the alert detail view (right-click on an alert to expand)
6. For MITRE heatmaps: **MITRE ATT&CK → Framework** tab
7. Use consistent naming matching the table above

## Dashboard Navigation Tips

```
Security Events           → All alerts with filtering
Threat Hunting            → Advanced search with KQL-like syntax
MITRE ATT&CK → Framework  → ATT&CK matrix heatmap
Integrity Monitoring      → FIM alerts specifically
Agents                    → Agent health and status
```

## Example Wazuh Dashboard Query (Threat Hunting)

To find brute force alerts:
```
rule.id:(5710 OR 5712 OR 100101 OR 100102 OR 100103)
```

To find all custom lab rules:
```
rule.id:(100101 OR 100102 OR 100103 OR 100201 OR 100202 OR 100203 OR 100301 OR 100302 OR 100401 OR 100402 OR 100501)
```
