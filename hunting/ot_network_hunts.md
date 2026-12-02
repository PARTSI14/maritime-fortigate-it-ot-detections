# OT network hunts – shipboard

Hypothesis-driven hunts for stage 3–4 of the [attack chain](../docs/attack-chain.md). Data: OT span-port sensor (Zeek / Suricata / commercial OT NDR) and FortiGate traffic logs.

> Shipboard OT protocols are often **unauthenticated** (NMEA 0183 over UDP, Modbus/TCP). Anything new talking to them is worth a look.

## Reference: common shipboard ports

| Port | Protocol / system |
|---|---|
| UDP 10110 / 60001 / multicast 239.192.0.x | NMEA 0183 over UDP (IEC 61162-450) – ECDIS, AIS, GNSS, radar |
| TCP 502 | Modbus/TCP – AMS, tank gauging, ballast |
| TCP 102 | S7comm – some engine control |
| TCP 20000 | DNP3 (rare onboard) |
| TCP 47808 / UDP | BACnet – HVAC on larger vessels |
| TCP 3389 / 5900 | RDP / VNC – ECDIS & AMS workstations, vendor support |
| TCP 445 | SMB – chart updates on ECDIS |

---

## H1 – VPN/IT host scanning OT subnets (ICS T0846)

**Hypothesis:** after gaining a VPN tunnel, the actor sweeps OT ranges.

```kql
let ot_subnets = dynamic(["10.50.0.0/16"]);
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DeviceVendor =~ "Fortinet" and ipv4_is_in_any_range(DestinationIP, ot_subnets)
| where not(ipv4_is_in_any_range(SourceIP, ot_subnets))
| summarize DistinctTargets = dcount(DestinationIP), DistinctPorts = dcount(DestinationPort),
            Denied = countif(DeviceAction in~ ("deny","block")) by SourceIP, bin(TimeGenerated, 10m)
| where DistinctTargets >= 15 or DistinctPorts >= 20
```

Zeek: `conn.log` – count distinct `id.resp_h` per `id.orig_h` in 10 min where `conn_state in (S0, REJ)`.

## H2 – Interactive sessions into ECDIS / AMS workstations (ICS T0886)

**Hypothesis:** actor uses RDP/VNC from a VPN or crew/admin IP to reach bridge or engine-room consoles.

```kql
let ot_workstations = dynamic(["10.50.1.10","10.50.1.11","10.50.2.20"]);  // ECDIS-1, ECDIS-2, AMS
CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DestinationIP in (ot_workstations) and DestinationPort in (3389, 5900, 5901, 22)
| summarize Sessions = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by SourceIP, DestinationIP, DestinationPort
| order by First desc
```

Validate each source against the vessel's approved remote-support list (vendor + ticket + time window).

## H3 – New Modbus clients (ICS T0801 / T0861)

**Hypothesis:** actor reads process values (tank pressure, engine status) from a non-HMI host.

Zeek (`modbus.log`):
```
cat modbus.log | zeek-cut id.orig_h id.resp_h func | sort | uniq -c | sort -rn
```
Flag any `id.orig_h` not in the HMI/AMS allow-list. Write function codes (`5, 6, 15, 16`) from anything except the engineering workstation = **critical**.

## H4 – NMEA traffic leaving the OT zone

**Hypothesis:** position/AIS/sensor data being exfiltrated or a host outside OT listening to/injecting NMEA.

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationPort in (10110, 60001) or DestinationIP startswith "239.192."
| where not(ipv4_is_in_any_range(SourceIP, dynamic(["10.50.0.0/16"])))
| summarize count() by SourceIP, DestinationIP, DestinationPort
```

## H5 – OT hosts talking to the internet / satcom directly

**Hypothesis:** implant on an OT host beacons out via VSAT/LEO.

```kql
let ot_subnets = dynamic(["10.50.0.0/16"]);
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where ipv4_is_in_any_range(SourceIP, ot_subnets) and not(ipv4_is_private(DestinationIP))
| where DeviceAction !in~ ("deny","block")
| summarize Bytes = sum(SentBytes), Conns = count(), Ports = make_set(DestinationPort, 10)
    by SourceIP, DestinationIP
| order by Conns desc
```
Expected exceptions: ECDIS chart-update servers, AMS vendor telemetry – document them.

## H6 – Satcom terminal management plane exposure

Satcom terminals (iDirect, Cobham SAILOR, Starlink router) sit **in front of** the FortiGate. Check:
- Management GUI reachable from the internet? (`shodan`/`censys` on vessel public IPs, from shore)
- Default credentials / known vulns – e.g. ST Engineering iDirect iQ-Series CVE-2026-38056…38059 *(per press, verify with CISA ICS advisory)*.
- FortiGate logs: admin logins whose source is the satcom terminal's LAN IP.

---

## Output of a hunt
For each hit: vessel, timeframe, source → destination, account, approved? (Y/N + ticket), action taken. Feed confirmed patterns back into `detections/`.
