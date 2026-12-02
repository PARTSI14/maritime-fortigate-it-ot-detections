# MITRE ATT&CK mapping

## Enterprise

| Tactic | Technique | Evidence | Detection |
|---|---|---|---|
| Reconnaissance | T1595.002 Vulnerability Scanning | MCA 02‑26: actors scan for unpatched FortiGate | Perimeter / honeypot |
| Initial Access | T1190 Exploit Public-Facing Application | CVE-2026-24858, CVE-2025-25252 | MFG-001, MFG-002 |
| Initial Access | T1078 Valid Accounts | FortiBleed leaked credentials | MFG-008 |
| Initial Access | T1133 External Remote Services | SSL-VPN, admin GUI over WAN | MFG-009 |
| Credential Access | T1110 / T1110.003 Brute Force / Spraying | MCA 02‑26 | MFG-007, MFG-008 |
| Persistence | T1136.001 Create Local Account | Rogue FortiGate admins | MFG-003, MFG-004 |
| Persistence | T1098 Account Manipulation | VPN users/groups modified | MFG-010 |
| Collection | T1005 Data from Local System | Config file download | MFG-005 |
| Credential Access | T1552.001 Credentials in Files | Config contains secrets | MFG-005 |
| Defense Evasion | T1562.004 Disable/Modify System Firewall | Policy changes VPN→OT | MFG-006, `fortigate_config_change_burst.kql` |
| Lateral Movement | T1021.001 RDP / T1021.002 SMB | VPN → IT → OT | `vpn_session_to_ot_subnet.kql` |
| Impact | T1657 Financial Theft (extortion) | Ransom note *VL Prosperity* | Playbook |

## ICS

| Tactic | Technique | Evidence | Detection |
|---|---|---|---|
| Initial Access | T0819 Exploit Public-Facing Application | FortiGate as OT boundary | MFG-001/002 |
| Initial Access | T0822 External Remote Services | VPN into ship network | MFG-008/009 |
| Initial Access | T0859 Valid Accounts | FortiBleed creds | MFG-008 |
| Lateral Movement | T0886 Remote Services | RDP/VNC to ECDIS / AMS | `it_to_ot_new_protocol.kql` |
| Discovery | T0846 Remote System Discovery | Scans of OT subnets *(assessed)* | `hunting/ot_network_hunts.md` H1 |
| Discovery | T0888 Remote System Information Discovery | | H1 |
| Collection | T0801 Monitor Process State | Reported reach to machinery monitoring *(unverified)* | H3, H4 |
| Collection | T0861 Point & Tag Identification | *(assessed)* | H3 |
| Inhibit Response | T0816 Device Restart/Shutdown | Not observed | — |
| Impact | T0882 Theft of Operational Information | Config / topology theft | MFG-005 |
| Impact | T0827 Loss of Control | **Not confirmed** | — |

> Techniques marked *(assessed)* / *(unverified)* are hypotheses for hunting, not confirmed observations.
