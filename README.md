# Maritime FortiGate IT→OT Detections

> Detection engineering pack for the **2026 maritime tanker campaign**: nation-state actors exploiting internet-exposed **Fortinet FortiGate** firewalls/VPNs on commercial vessels, then reaching shipboard OT networks.

![status](https://img.shields.io/badge/status-active-brightgreen) ![sigma](https://img.shields.io/badge/Sigma-rules-blue) ![kql](https://img.shields.io/badge/KQL-Sentinel-0078D4) ![attack](https://img.shields.io/badge/MITRE-ATT%26CK%20Enterprise%20%2B%20ICS-red) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

<p align="center">
  <img src="maritime-fortigate-linkedin.png" alt="Threat brief" width="700">
</p>

---

## TL;DR

| | |
|---|---|
| **What** | Up to ~50 tankers (oil, LPG, LNG, chemicals) reportedly targeted. Initial access via FortiGate firewall/VPN; suspected pivot from ship IT toward OT (engine/machinery monitoring, cargo systems). |
| **When** | Boardings Aug 2026 → USCG/FBI Maritime Cyber Alert 02‑26 (4 Sep 2026) → WSJ report (23 Nov 2026) → ongoing (Dec 2026). |
| **Who** | **Unattributed.** Iran reported as primary suspect; Russia also considered; a US official said no evidence of Iranian involvement has been found. |
| **CVEs (per MCA 02‑26)** | `CVE-2026-24858` (FortiCloud SSO auth bypass, CISA KEV), `CVE-2025-25252`, plus **FortiBleed** (credential-exposure trend, no CVE, ~74k devices). |
| **Impact** | FBI/USCG report no operational disruption so far. Bomb threats/ransom notes to crews (e.g. *VL Prosperity*). Control of machinery **not confirmed**. |
| **This repo** | 10 Sigma rules (incl. 3 correlations) · 9 KQL analytics · OT hunting queries · FortiGate config auditor (Python) · vessel IR playbook · ATT&CK Enterprise + ICS mapping. |

> ⚠️ **Confidence note.** Public reporting contains **no IOCs** (no IPs/hashes/domains). Everything here is **behaviour-based**. Items marked *(unverified)* come from press/vendor reporting, not from official advisories.

---

## Attack chain (assessed)

```mermaid
flowchart LR
    A[Internet scan /<br/>FortiBleed creds] -->|CVE-2026-24858<br/>CVE-2025-25252<br/>brute force| B[FortiGate<br/>admin / SSL-VPN]
    B --> C[Rogue local admin<br/>+ VPN user<br/>+ config download]
    C --> D[Ship IT LAN<br/>crew / admin PCs]
    D -->|flat or weak<br/>segmentation| E[OT: ECDIS, engine &<br/>machinery monitoring,<br/>cargo / tank systems]
    C --> F[Persistence:<br/>policy changes,<br/>new VPN portal]
    E -.->|unconfirmed| G[Impair / manipulate<br/>process]
    B -.-> H[Extortion:<br/>ransom note,<br/>bomb threats]
```

Details: [`docs/attack-chain.md`](docs/attack-chain.md) · Timeline: [`docs/timeline.md`](docs/timeline.md) · ATT&CK: [`docs/attack-mapping.md`](docs/attack-mapping.md)

---

## Detection coverage

### Sigma (`detections/sigma/`) – FortiGate syslog (key=value)

| ID | Rule | ATT&CK | Level |
|---|---|---|---|
| MFG-001 | FortiCloud SSO admin login (any) | T1078.004, T1190 | medium |
| MFG-002 | FortiCloud SSO login by known malicious account (CVE-2026-24858 IOC) | T1190 | critical |
| MFG-003 | Local admin account created on FortiGate | T1136.001 | high |
| MFG-004 | Admin created with name from known CVE-2026-24858 campaign | T1136.001 | critical |
| MFG-005 | FortiGate configuration file downloaded / backed up | T1005, T1552.001 | high |
| MFG-006 | Firewall policy added/changed allowing VPN → OT | T1562.004 | high |
| MFG-007 | SSL-VPN brute force (many failures from one source) | T1110 | medium |
| MFG-008 | SSL-VPN login success after failures (password spray success) | T1110.003, T1078 | high |
| MFG-009 | Admin login from public IP on WAN interface | T1133 | high |
| MFG-010 | SSL-VPN / admin user added or changed shortly after SSO login (correlation) | T1098 | critical |

### KQL – Microsoft Sentinel (`detections/kql/`) – `CommonSecurityLog` (Fortinet CEF)

Same logic as Sigma plus correlation & OT-zone analytics:
Save `_helpers.kql` as the function `FortiGateEvents` first. Highlights: `sso_login_then_admin_create.kql`, `vpn_session_to_ot_subnet.kql`, `it_to_ot_new_protocol.kql`, `fortigate_config_change_burst.kql`.

### Hunting (`hunting/`)
- OT network hunts (Zeek-style / KQL): NMEA 0183 over UDP, Modbus/TCP, unexpected RDP/SMB/VNC into ECDIS & engine-room workstations, new outbound from OT to satcom.
- Satcom/VSAT management-plane exposure checks.

### Tooling (`tools/fortigate_config_audit.py`)
Offline audit of a FortiGate config backup (`.conf`). Flags: FortiCloud SSO enabled, admin access on WAN, admins without trusted hosts, no MFA on VPN/admin, default admin port, suspicious admin names, permissive VPN→OT policies, EOL FortiOS branch.

```bash
python3 tools/fortigate_config_audit.py path/to/fgt-backup.conf --ot-subnets 10.50.0.0/16 --json
```

---

## Quick start

```bash
git clone https://github.com/PARTSI14/maritime-fortigate-it-ot-detections
cd maritime-fortigate-it-ot-detections
pip install sigma-cli pysigma-backend-splunk pytest

# validate rules
sigma check -c .sigma-validation.yml detections/sigma/

# convert (example: Splunk)
sigma convert -t splunk --without-pipeline detections/sigma/

# run the auditor tests
pytest -q
```

**Field mapping.** Sigma rules use native FortiOS syslog fields (`type`, `subtype`, `logid`, `action`, `user`, `ui`, `cfgpath`, …). For Sentinel these live in `CommonSecurityLog` columns / `AdditionalExtensions` – see [`docs/field-mapping.md`](docs/field-mapping.md).

---

## Mitigations (from USCG/FBI MCA 02‑26)

1. Patch FortiOS for **CVE-2026-24858** and **CVE-2025-25252**; reduce exposure even where no CVE applies (FortiBleed).
2. Retain and review **firewall + VPN logs**.
3. Validate **IT/OT segmentation**, firewall rules, unknown accounts; consider non-default ports.
4. **Reset credentials** (especially admin) – assume FortiBleed exposure.
5. **MFA** on all VPN profiles and admin portals.
6. **Replace EOL** devices.

Plus: disable FortiCloud SSO admin login if not required (`config system saml` → `set forticloud-sso disable`) and restrict admin access to trusted hosts / out-of-band management.

Full IR checklist for a vessel: [`playbooks/vessel-fortigate-compromise.md`](playbooks/vessel-fortigate-compromise.md)

---

## Repository layout

```
.
├── detections/
│   ├── sigma/        # 10 Sigma rules (FortiOS syslog)
│   └── kql/          # Sentinel analytics
├── hunting/          # OT + satcom hunting queries
├── playbooks/        # Incident response for a compromised vessel
├── tools/            # FortiGate config auditor
├── tests/            # pytest + sample configs/logs
└── docs/             # timeline, attack chain, ATT&CK, field mapping
```

---

## Sources

- U.S. Coast Guard & FBI – **Maritime Cyber Alert 02‑26: Fortinet FortiGate Vulnerabilities** (4 Sep 2026, TLP:CLEAR) – uscg.mil
- Fortinet PSIRT **FG-IR-26-060** – Administrative FortiCloud SSO authentication bypass (CVE-2026-24858)
- Fortinet blog – *Analysis of Single Sign-On Abuse on FortiOS*
- Arctic Wolf – CVE-2026-24858 exploitation bulletin (Jan 2026)
- The Wall Street Journal (23–24 Nov 2026), via Maritime Executive, Israel Hayom, NPR coverage
- TechRadar – *Cyberattacks against tankers are on the rise* (2 Dec 2026)
- Cloud Security Alliance research note – *Up to Fifty Ships* (Nov 2026)

## Disclaimer

Educational / defensive research. Rules are starting points: **tune and test in your environment**. No exploit code. Attribution in this repo reflects public reporting only.

## Author

**PARTSI14** – detection engineering & threat analysis. See also: [`sandworm-ukraine-grid-ics-attacks`](https://github.com/PARTSI14/sandworm-ukraine-grid-ics-attacks), [`detection-as-code`](https://github.com/PARTSI14/detection-as-code).

License: MIT
