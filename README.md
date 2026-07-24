# 🛡️ Home SOC Lab — Wazuh SIEM + Suricata IDS + Active Response

A home Security Operations Center (SOC) lab built to simulate real-world threat detection, automated incident response, network intrusion detection, and real-time email alerting.

---

## 📌 Overview

This lab simulates a real enterprise SOC environment with **two detection layers**:
- **Host-based detection** via Wazuh SIEM — monitors logins, file changes, system events
- **Network-based detection** via Suricata IDS — monitors network traffic for attack patterns
- **Active Response** automatically blocks malicious IPs in real time
- **Email alerts** notify the SOC analyst instantly when threats are detected
- All events mapped to **MITRE ATT&CK framework**
- **GDPR, HIPAA, PCI DSS, NIST 800-53** compliance frameworks automatically triggered

---

## 🛠️ Tools & Technologies

| Tool | Role |
|------|------|
| Wazuh 4.7.5 | SIEM — log analysis, threat detection, active response |
| Suricata 6.0.4 | Network IDS — real-time network traffic analysis |
| Ubuntu 22.04 | Wazuh + Suricata server |
| Kali Linux 2026 | Attacker machine |
| VMware Workstation 17 | Virtualization platform |
| Hydra | Brute force attack simulation |
| Nmap | Network reconnaissance simulation |
| OpenSSH | Attack surface for brute force testing |
| Postfix + Gmail SMTP | Email alert delivery |
| auditd | System audit logging |
| Emerging Threats ruleset | Suricata community detection rules |

---

## 🏗️ Lab Architecture

```
┌──────────────────────────────────────────────────────────┐
│                  VMware Workstation 17                    │
│                                                           │
│  ┌──────────────────────────┐   ┌──────────────────────┐ │
│  │      Ubuntu 22.04        │   │    Kali Linux        │ │
│  │    192.168.31.131        │   │  192.168.31.130      │ │
│  │                          │   │                      │ │
│  │  ● Wazuh Manager         │◄──┤  ● Nmap (recon)     │ │
│  │  ● Wazuh Dashboard       │   │  ● Hydra (bruteforce)│ │
│  │  ● Wazuh Indexer         │   │  ● SSH attacks       │ │
│  │  ● Suricata IDS (ens33)  │   │                      │ │
│  │  ● Postfix (email relay) │   └──────────────────────┘ │
│  │  ● Active Response       │                             │
│  └────────────┬─────────────┘                             │
│               │ Email alerts                              │
│               ▼                                           │
│          📧 Gmail Inbox (SOC Analyst)                    │
└──────────────────────────────────────────────────────────┘
```

---

## 🔍 Detection Layers

### Layer 1 — Host-Based Detection (Wazuh)
Monitors everything happening **on** the machine:
- Failed login attempts
- Successful logins
- Package installations
- File integrity changes
- System configuration changes
- Privilege escalation

### Layer 2 — Network-Based Detection (Suricata)
Monitors all **network traffic** hitting the machine:
- Port scans
- Network reconnaissance
- Known attack signatures
- Suspicious traffic patterns

**Custom Suricata rule written for this lab:**
```
alert tcp any any -> 192.168.31.131 any (
  msg:"Nmap Port Scan Detected";
  flags:S;
  threshold:type threshold, track by_src, count 5, seconds 2;
  sid:9000001;
  rev:1;
)
```

---

## ⚔️ Attack Scenarios Simulated

### 1. Network Reconnaissance
**Tool:** Nmap
**Command:**
```bash
nmap -sV -sC 192.168.31.131
```
**Detected by:** Suricata (Rule 9000001) + Wazuh (Rule 86601)

**Suricata fast.log output:**
```
[1:9000001:1] Nmap Port Scan Detected
{TCP} 192.168.31.130:37238 -> 192.168.31.131:7100
{TCP} 192.168.31.130:37238 -> 192.168.31.131:2383
{TCP} 192.168.31.130:37238 -> 192.168.31.131:512
... (hundreds of port hits logged)
```

**Wazuh Dashboard:** Shows "Suricata: Alert — Nmap Port Scan Detected" (Rule 86601)

---

### 2. SSH Brute Force Attack
**Tool:** Hydra
**Command:**
```bash
hydra -l root -P /usr/share/wordlists/rockyou.txt -t 4 ssh://192.168.31.131
```
**Detected by:** Wazuh host-based detection

**MITRE ATT&CK Mapping:**
- Technique: **T1110 — Brute Force**
- Tactic: **Credential Access**

**Wazuh Detection:**
- Rule 5760 — Level 5 — Single authentication failure
- Rule 2502 — Level 10 — Multiple authentication failures
- Rule 5763 — Level 10 — Brute force on system
- Generated **4,500+ alerts**

---

## 🤖 Automated Active Response

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>2502</rules_id>
  <timeout>180</timeout>
</active-response>
```

**Result:**
- Brute force detected → IP auto-blocked → Hydra gets timeout
- After 180 seconds → IP automatically unblocked (Rule 652)

---

## 📧 Real-Time Email Alerting

Configured Wazuh + Postfix + Gmail SMTP to send instant alerts to the SOC analyst.

**Email received during brute force:**
```
Subject: Wazuh notification - hasan-virtual-machine - Alert level 10

Rule: 5763 fired (level 10) -> "sshd: brute force trying to get access"
Src IP: 192.168.31.130
User: root

Jul 23 20:39:49 hasan-virtual-machine sshd: Failed password for root
from 192.168.31.130 port 34984 ssh2
```

---

## 🗺️ MITRE ATT&CK Navigator

A custom ATT&CK Navigator layer was created mapping all detected techniques.
The JSON layer file is included in this repository — import it at **https://mitre-attack.github.io/attack-navigator/**

| Technique ID | Name | Detected By |
|-------------|------|-------------|
| T1595 | Active Scanning | Suricata + Wazuh |
| T1110 | Brute Force | Wazuh (Rule 2502, 5763) |
| T1046 | Network Service Discovery | Suricata (Rule 9000001) |
| T1562 | Impair Defenses | Wazuh (T1562.001) |
| T1078 | Valid Accounts | Wazuh login alerts |
| T1548 | Abuse Elevation Control | Wazuh sudo alerts |

---

## 📊 Full Alert Summary

| Alert | Tool | Rule ID | Level |
|-------|------|---------|-------|
| Nmap Port Scan Detected | Suricata + Wazuh | 86601 | 3 |
| SSH authentication failed | Wazuh | 5760 | 5 |
| Brute force detected | Wazuh | 2502 | 10 |
| Brute force on system | Wazuh | 5763 | 10 |
| Max auth attempts exceeded | Wazuh | 5758 | 8 |
| Host auto-blocked | Wazuh Active Response | 651 | 3 |
| Host auto-unblocked | Wazuh Active Response | 652 | 3 |
| Defense Evasion | Wazuh MITRE | T1562.001 | — |

**Total alerts generated: 4,500+**

---

## 🔍 Compliance Frameworks Triggered

| Framework | Controls |
|-----------|----------|
| GDPR | IV_35.7.d, IV_32.2 |
| HIPAA | 164.312.b |
| PCI DSS | 10.2.4, 10.2.5 |
| NIST 800-53 | AU.14, AC.7 |
| TSC | CC6.1, CC6.8, CC7.2, CC7.3 |

---

## 🔄 Full Incident Response Workflow

```
1. 🔍 Attacker scans network (Nmap)
          ↓
2. 🚨 Suricata detects port scan → Wazuh shows alert
          ↓
3. ⚔️  Attacker launches SSH brute force (Hydra)
          ↓
4. 🚨 Wazuh detects multiple failures (Level 10)
          ↓
5. 📧 SOC analyst receives email alert instantly
          ↓
6. 🚫 Wazuh auto-blocks attacker IP
          ↓
7. ❌ Attack stopped — Hydra gets timeout
          ↓
8. ⏱️  After 180 seconds IP auto-unblocked
          ↓
9. 📋 SOC analyst reviews dashboard, writes report
```

---

## 📚 Key Learnings

- Deploying a full Wazuh SIEM stack from scratch
- Configuring Suricata IDS with custom detection rules
- Integrating Suricata alerts into Wazuh dashboard
- Writing custom Suricata rules for specific attack patterns
- Configuring automated active response (auto IP blocking)
- Setting up real-time email alerting for critical events
- Reading and triaging alerts like a real SOC analyst
- How MITRE ATT&CK techniques map to real attacks
- Dual-layer detection: host-based + network-based

---

## 🚀 In Progress / Coming Soon

- [ ] Add Windows VM as additional monitored agent
- [ ] Add privilege escalation attack scenario
- [ ] Set up Wazuh vulnerability scanning module
- [ ] Add persistence attack simulation

---

## 👤 Author

**Hasan** — Final Year CS (Network & Security) Student
Universiti Teknologi Malaysia (UTM)
GitHub: [github.com/HASAN-HATEM](https://github.com/HASAN-HATEM)
