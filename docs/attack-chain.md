# Attack chain – assessed

Assessment built from MCA 02‑26, Fortinet PSIRT (CVE-2026-24858) and press reporting. **Moderate confidence** for stages 1–3, **low** for 4–5.

## Typical vessel network

```
 Internet ── VSAT / LEO (Starlink) terminal
                 │
           ┌─────┴──────┐
           │  FortiGate │  ← SSL-VPN for shore support / vendor remote access
           └─────┬──────┘
     ┌───────────┼──────────────────────┐
  Crew Wi-Fi   Ship admin LAN        "OT" (often poorly separated)
               (master PC,            ├─ ECDIS / radar (legacy Windows)
                email, PMS)           ├─ AIS transponder, NMEA 0183/2000 bus
                                      ├─ Engine & machinery monitoring (AMS)
                                      ├─ Cargo / tank-gauging, ballast
                                      └─ Vendor remote-maintenance boxes
```

Key weaknesses: one firewall does everything (internet edge + VPN + IT/OT boundary), VPN accounts shared with shore/vendors, management interface reachable over satcom, long patch cycles (ship only patched in port).

## Stages

### 1. Initial access – T1190 / T1078 / T1110 / T1133
- **CVE-2026-24858**: attacker with own FortiCloud account + registered device logs in as admin to other customers' devices when *FortiCloud SSO* is enabled.
- **CVE-2025-25252**: named in MCA 02‑26 (see Fortinet advisory for details).
- **FortiBleed**: ~74k leaked Fortinet credentials → straight login to admin GUI or SSL-VPN; brute force where no MFA.

### 2. Establish control of the firewall – T1136.001 / T1098 / T1005
Observed in the Jan 2026 CVE-2026-24858 campaign (automated, seconds):
- Create local admin (`audit`, `backup`, `itadmin`, `secadmin`, `support`, `backupadmin`, `deploy`, `remoteadmin`, …).
- Create VPN-enabled user / add to VPN group.
- Download full config (contains hashed/encrypted creds, LDAP binds, IPsec PSKs, topology).

### 3. Move inside – T1021 / T1570 / ICS T0886 Remote Services
- New SSL-VPN tunnel → admin LAN.
- Firewall policy changes to open VPN pool → OT subnets (or use pre-existing flat network).
- RDP/VNC/SMB to ECDIS or machinery workstations; vendor remote tools.

### 4. OT reach – ICS T0846 / T0861 / T0801 *(unconfirmed)*
- Discovery of OT assets, reading point/tag values (tank pressure, engine status).
- Reports of propulsion-system "access" assessed as **visibility, not control**.

### 5. Effects / coercion – T1657 / ICS T0882 *(partially confirmed)*
- Ransom note to captain, bomb threats, messages warning against carrying US energy.
- Possible erratic navigation / cargo-monitoring malfunction (*Vivit Africa*) – cause not established.

## Detection opportunities (by stage)

| Stage | Data source | Where in repo |
|---|---|---|
| 1 | FortiGate event/system logs (admin login, SSO), event/vpn | MFG-001, -002, -007, -008, -009 |
| 2 | FortiGate config-change logs (`cfgpath`) | MFG-003, -004, -005, -010 |
| 3 | FortiGate traffic logs, VPN pool → OT | MFG-006, `vpn_session_to_ot_subnet.kql` |
| 4 | OT network sensor / Zeek / span port | `hunting/ot_network_hunts.md` |
| 5 | Crew reporting, email, satcom | playbook |
