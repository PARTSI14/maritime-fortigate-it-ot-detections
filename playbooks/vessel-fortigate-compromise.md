# Playbook – Suspected FortiGate compromise on a vessel

**Trigger:** any of MFG-002, MFG-004, MFG-010 (critical) · MFG-001/003/005/006/008/009 (high, after triage) · USCG/flag-state notification · crew report of threats or abnormal systems.

**Principle:** *Safety of navigation first.* No containment step may degrade navigation, propulsion or cargo safety without the Master's agreement. The ship's crew must be able to operate manually.

---

## 0. Roles

| Role | Who |
|---|---|
| Incident lead | Shore SOC / CSO (Company Security Officer) |
| Onboard lead | Master + Chief Engineer + ETO |
| Network | Fleet IT (FortiGate admins) |
| OT | AMS / ECDIS vendor support (under ticket) |
| External | Flag state, P&I club, insurer, authorities (see §6) |

## 1. Triage (0–30 min)

- [ ] Confirm alert is real: pull FortiGate `event/system` and `event/vpn` logs for last 30 days (export **before** any change).
- [ ] Check for: FortiCloud SSO logins, new admins, new local users / VPN groups, config downloads, new firewall policies, admin logins from public IPs.
- [ ] Record FortiOS version → compare with fixed versions for **CVE-2026-24858** and **CVE-2025-25252**.
- [ ] Ask the bridge & engine room: any unusual behaviour? (ECDIS freezing, AIS anomalies, alarms, cargo/tank readings, unexpected remote sessions, messages/threats received).
- [ ] Severity:
  - **SEV1** – evidence of access into OT, or threats to crew/vessel.
  - **SEV2** – firewall compromised (rogue admin / config export), no OT evidence yet.
  - **SEV3** – suspicious login, no persistence found.

## 2. Contain (coordinate with Master)

Firewall:
- [ ] Disable FortiCloud SSO admin login: `config system saml` → `set forticloud-sso disable` → `end`.
- [ ] Remove rogue admins / VPN users / groups / portals; **screenshot & export first**.
- [ ] Restrict admin access: `set trusthost1 <shore-mgmt>/32` per admin; remove `https`/`ssh` from WAN `allowaccess`.
- [ ] Disable SSL-VPN temporarily or restrict to known source IPs; force MFA.
- [ ] Block VPN pool → OT policies; if OT is flat with IT, add an explicit deny from IT/VPN to OT ranges (keep ECDIS chart-update path only if needed, under watch).

OT (only with Master/Chief Engineer agreement):
- [ ] Physically disconnect vendor remote-access boxes not in use.
- [ ] Do **not** power-cycle ECDIS / AMS / engine control unless instructed; switch navigation to backup ECDIS / paper charts if integrity is in doubt.
- [ ] Verify GNSS/AIS against independent sources (radar, visual, celestial).

## 3. Investigate

- [ ] Full FortiGate config export + `diagnose sys top`, `get system status`, `diagnose debug crashlog read`, `execute log display`.
- [ ] Look for persistence on the appliance (Fortinet has documented symlink-based read-only persistence in past campaigns – check Fortinet integrity tools/guidance for your version).
- [ ] VPN sessions: map each `tunnelip` → internal destinations (traffic logs).
- [ ] Endpoint triage on admin LAN and any OT workstation reached (memory + disk where possible; many are legacy Windows – coordinate with vendor).
- [ ] Hunts H1–H6 in [`hunting/ot_network_hunts.md`](../hunting/ot_network_hunts.md).
- [ ] Check satcom terminal (iDirect / Cobham / Starlink) management logs and credentials.

## 4. Eradicate & recover

- [ ] Upgrade FortiOS to a fixed release (or replace if EOL – MCA 02‑26 #6).
- [ ] If compromise confirmed: factory reset + clean config rebuild (do not restore the exported config blindly).
- [ ] **Rotate everything in the config:** admin passwords, local users, LDAP/RADIUS binds, IPsec PSKs, certificates, SNMP communities, API tokens.
- [ ] Assume FortiBleed exposure: reset all VPN credentials fleet-wide, enforce MFA.
- [ ] Re-validate IT/OT segmentation; document allowed flows.

## 5. Lessons learned
- Root cause (CVE vs. credential), dwell time, OT reach.
- New detections → `detections/` (PR).
- Fleet-wide sweep with `tools/fortigate_config_audit.py` on all vessel backups.

## 6. Reporting (US context – adapt for your flag)

| To | When | Contact |
|---|---|---|
| National Response Center (US waters / US-bound) | Without delay for maritime cyber incidents | 1-800-424-8802 (24x7) |
| Coast Guard Cyber Command watch | Immediate assistance | 202-372-2904 (24x7) |
| USCG maritime cyber questions | — | maritimecyber@uscg.mil |
| Flag state administration / CSIRT | Per flag requirements | — |
| EU: national CSIRT under NIS2 (if in scope) | Early warning 24h, notification 72h | — |
| P&I club / insurer | Per policy | — |

Contacts from USCG/FBI Maritime Cyber Alert 02‑26 (4 Sep 2026).
