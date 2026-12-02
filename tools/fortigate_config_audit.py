#!/usr/bin/env python3
"""
fortigate_config_audit.py - offline audit of a FortiGate configuration backup
against the exposure patterns used in the 2026 maritime FortiGate campaign
(USCG/FBI Maritime Cyber Alert 02-26, CVE-2026-24858, CVE-2025-25252, FortiBleed).

Reads a FortiOS .conf backup; never connects to a device.

Usage:
    python3 fortigate_config_audit.py backup.conf [--ot-subnets 10.50.0.0/16,192.168.100.0/24] [--json]

Exit code: 0 = no HIGH/CRITICAL findings, 1 = at least one HIGH/CRITICAL, 2 = usage/parse error.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

CAMPAIGN_ADMIN_NAMES = {
    "audit", "backup", "itadmin", "secadmin", "support",
    "backupadmin", "deploy", "remoteadmin",
}
MGMT_PROTOCOLS = {"https", "http", "ssh", "telnet", "fgfm"}
INSECURE_PROTOCOLS = {"http", "telnet"}
WAN_NAME_HINT = re.compile(r"^(wan\d*|port1|internet|vsat|starlink|sat\w*|lte\w*|ppp\w*)$", re.I)


# --------------------------------------------------------------------------- parser
@dataclass
class Node:
    """A `config` block or an `edit` entry."""
    name: str
    settings: dict[str, list[str]] = field(default_factory=dict)
    children: dict[str, "Node"] = field(default_factory=dict)   # config sub-blocks
    entries: dict[str, "Node"] = field(default_factory=dict)    # edit entries

    def get(self, key: str, default: str | None = None) -> str | None:
        vals = self.settings.get(key)
        return " ".join(vals) if vals else default

    def get_list(self, key: str) -> list[str]:
        return list(self.settings.get(key, []))


def _tokens(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:  # unbalanced quotes in e.g. comments
        return line.split()


def parse_config(text: str) -> tuple[Node, dict[str, str]]:
    """Parse FortiOS CLI config into a tree. Returns (root, header_metadata)."""
    root = Node("root")
    stack: list[Node] = [root]
    meta: dict[str, str] = {}

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.match(r"#([\w-]+)=(.*)", line)
            if m:
                meta[m.group(1)] = m.group(2)
            continue
        tok = _tokens(line)
        if not tok:
            continue
        kw = tok[0]
        cur = stack[-1]
        if kw == "config":
            path = " ".join(tok[1:])
            node = cur.children.setdefault(path, Node(path))
            stack.append(node)
        elif kw == "edit":
            name = tok[1] if len(tok) > 1 else ""
            node = cur.entries.setdefault(name, Node(name))
            stack.append(node)
        elif kw in ("next", "end"):
            if len(stack) > 1:
                stack.pop()
        elif kw == "set" and len(tok) >= 2:
            cur.settings[tok[1]] = tok[2:]
        elif kw == "unset" and len(tok) >= 2:
            cur.settings.pop(tok[1], None)
    return root, meta


# --------------------------------------------------------------------------- findings
@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    remediation: str
    reference: str = ""


def _block(root: Node, path: str) -> Node | None:
    return root.children.get(path)


def _version(meta: dict[str, str]) -> tuple[str | None, tuple[int, int, int] | None]:
    cv = meta.get("config-version", "")
    m = re.search(r"-(\d+)\.(\d+)\.(\d+)-", cv)
    if not m:
        return None, None
    v = tuple(int(x) for x in m.groups())
    return ".".join(map(str, v)), v  # type: ignore[return-value]


def _addr_networks(root: Node, name: str, _seen: set[str] | None = None) -> list[ipaddress.IPv4Network]:
    """Resolve a firewall address / addrgrp name to networks. 'all' -> 0.0.0.0/0."""
    if name.lower() == "all":
        return [ipaddress.ip_network("0.0.0.0/0")]
    _seen = _seen or set()
    if name in _seen:
        return []
    _seen.add(name)
    nets: list[ipaddress.IPv4Network] = []
    addr = _block(root, "firewall address")
    if addr and name in addr.entries:
        sub = addr.entries[name].get_list("subnet")
        if len(sub) == 2:
            try:
                nets.append(ipaddress.ip_network(f"{sub[0]}/{sub[1]}", strict=False))
            except ValueError:
                pass
        elif len(sub) == 1:
            try:
                nets.append(ipaddress.ip_network(sub[0], strict=False))
            except ValueError:
                pass
        rng = (addr.entries[name].get("start-ip"), addr.entries[name].get("end-ip"))
        if all(rng):
            try:
                nets.extend(ipaddress.summarize_address_range(
                    ipaddress.ip_address(rng[0]), ipaddress.ip_address(rng[1])))
            except ValueError:
                pass
    grp = _block(root, "firewall addrgrp")
    if grp and name in grp.entries:
        for member in grp.entries[name].get_list("member"):
            nets.extend(_addr_networks(root, member, _seen))
    return nets


def audit(root: Node, meta: dict[str, str], ot_subnets: list[ipaddress.IPv4Network]) -> list[Finding]:
    f: list[Finding] = []

    # --- FG-01 FortiCloud SSO admin login (CVE-2026-24858 / CVE-2025-59718)
    saml = _block(root, "system saml")
    glob = _block(root, "system global")
    sso_on = (saml is not None and saml.get("forticloud-sso") == "enable") or \
             (glob is not None and glob.get("admin-forticloud-sso-login") == "enable")
    if sso_on:
        f.append(Finding("FG-01", "HIGH", "FortiCloud SSO administrative login enabled",
                         "Admin login via FortiCloud SSO is enabled. CVE-2026-24858 allowed attackers with "
                         "their own FortiCloud account to log in to other customers' devices with this setting.",
                         "Patch FortiOS; if SSO is not required: config system saml / set forticloud-sso disable "
                         "(and/or config system global / set admin-forticloud-sso-login disable).",
                         "FG-IR-26-060, MCA 02-26"))

    # --- FG-02/03 management protocols on WAN-like interfaces
    ifaces = _block(root, "system interface")
    if ifaces:
        for name, node in ifaces.entries.items():
            access = {a.lower() for a in node.get_list("allowaccess")}
            is_wan = node.get("role") == "wan" or bool(WAN_NAME_HINT.match(name))
            mgmt = access & MGMT_PROTOCOLS
            if is_wan and mgmt:
                f.append(Finding("FG-02", "HIGH", f"Management access on WAN interface '{name}'",
                                 f"allowaccess includes {sorted(mgmt)} on an internet/satcom-facing interface.",
                                 "Remove https/ssh/http/telnet/fgfm from WAN allowaccess; manage via VPN or "
                                 "out-of-band with trusted hosts.", "MCA 02-26 (reduce attack surface)"))
            insecure = access & INSECURE_PROTOCOLS
            if insecure:
                f.append(Finding("FG-03", "MEDIUM", f"Insecure management protocol on '{name}'",
                                 f"Cleartext protocol(s) {sorted(insecure)} enabled.",
                                 "Disable http/telnet; use https/ssh only.", ""))

    # --- FG-04..07 admin accounts
    admins = _block(root, "system admin")
    if admins:
        for name, node in admins.entries.items():
            if name.lower() in CAMPAIGN_ADMIN_NAMES:
                f.append(Finding("FG-04", "CRITICAL", f"Admin account name matches CVE-2026-24858 campaign: '{name}'",
                                 "Attackers created local admins with this name after FortiCloud SSO abuse.",
                                 "Verify the account's origin immediately; if unknown treat device as compromised.",
                                 "Fortinet PSIRT blog: Analysis of SSO abuse on FortiOS"))
            trusthosts = [k for k in node.settings if k.startswith("trusthost")]
            open_trust = all(" ".join(node.settings[k]) in ("0.0.0.0 0.0.0.0", "0.0.0.0/0") for k in trusthosts)
            if not trusthosts or open_trust:
                f.append(Finding("FG-05", "MEDIUM", f"Admin '{name}' has no trusted-host restriction",
                                 "Account can log in from any source address.",
                                 "Set trusthost1..n to shore management / jump-host addresses.",
                                 "MCA 02-26 #3"))
            profile = node.get("accprofile", "")
            two_factor = node.get("two-factor", "disable")
            if profile == "super_admin" and two_factor in ("disable", None) and not node.get("remote-auth"):
                f.append(Finding("FG-06", "MEDIUM", f"super_admin '{name}' without MFA",
                                 "Local super_admin has two-factor disabled.",
                                 "Enable FortiToken/email/SMS two-factor or move to remote auth with MFA.",
                                 "MCA 02-26 #5"))

    # --- FG-08 default admin ports
    if glob is not None:
        sport = glob.get("admin-sport", "443")
        ssh_port = glob.get("admin-ssh-port", "22")
        if sport == "443" or ssh_port == "22":
            f.append(Finding("FG-08", "LOW", "Default admin ports in use",
                             f"admin-sport={sport}, admin-ssh-port={ssh_port}.",
                             "Consider custom ports (reduces opportunistic scanning; not a control on its own).",
                             "MCA 02-26 #3"))

    # --- FG-09 SSL-VPN users without MFA
    vpn = _block(root, "vpn ssl settings")
    if vpn is not None and vpn.get("status", "enable") != "disable":
        users = _block(root, "user local")
        no_mfa = []
        if users:
            for uname, unode in users.entries.items():
                if unode.get("status", "enable") == "disable":
                    continue
                if unode.get("two-factor", "disable") == "disable":
                    no_mfa.append(uname)
        if no_mfa:
            f.append(Finding("FG-09", "HIGH", "SSL-VPN enabled with local users lacking MFA",
                             f"{len(no_mfa)} local user(s) without two-factor: {', '.join(sorted(no_mfa)[:10])}",
                             "Enforce MFA on all VPN user profiles; reset credentials (assume FortiBleed exposure).",
                             "MCA 02-26 #4, #5"))

    # --- FG-10/11 VPN -> OT / any policies
    policies = _block(root, "firewall policy")
    if policies:
        for pid, node in policies.entries.items():
            if node.get("status") == "disable" or node.get("action", "deny") != "accept":
                continue
            src = node.get_list("srcintf")
            if not any(s.startswith("ssl.") or "tunnel" in s.lower() for s in src):
                continue
            dst_nets = [n for d in node.get_list("dstaddr") for n in _addr_networks(root, d)]
            services = {s.upper() for s in node.get_list("service")}
            hits_ot = [str(o) for o in ot_subnets if any(o.overlaps(n) for n in dst_nets)]
            label = node.get("name") or pid
            if hits_ot:
                f.append(Finding("FG-10", "HIGH", f"Policy {label}: SSL-VPN allowed into OT network",
                                 f"srcintf={src}, dst overlaps OT {hits_ot}, service={sorted(services)}.",
                                 "Restrict to named vendor users, specific hosts/ports, time schedule and MFA; "
                                 "log all sessions.", "MCA 02-26 #3 (IT/OT segmentation)"))
            if any(n.prefixlen == 0 for n in dst_nets) and "ALL" in services:
                f.append(Finding("FG-11", "HIGH", f"Policy {label}: SSL-VPN to 'all' with service ALL",
                                 "VPN users can reach every internal network on every port.",
                                 "Replace with least-privilege destinations and services.", ""))

    # --- FG-12 version / EOL
    ver_s, ver = _version(meta)
    if ver:
        if ver[0] < 7:
            f.append(Finding("FG-12", "HIGH", f"FortiOS {ver_s} is end-of-life",
                             "Branch no longer receives security fixes.",
                             "Upgrade or replace the device.", "MCA 02-26 #6"))
        elif ver[:2] == (7, 0):
            f.append(Finding("FG-12", "MEDIUM", f"FortiOS {ver_s} branch at/near end of support",
                             "Verify support status on Fortinet's product life-cycle page.",
                             "Plan upgrade to a supported branch.", "MCA 02-26 #6"))
        f.append(Finding("FG-13", "INFO", f"FortiOS version {ver_s}",
                         "Check against fixed versions for CVE-2026-24858 (FG-IR-26-060) and CVE-2025-25252.",
                         "Patch to a fixed release.", "FortiGuard PSIRT"))

    return sorted(f, key=lambda x: -SEVERITY_ORDER[x.severity])


# --------------------------------------------------------------------------- CLI
def _parse_subnets(s: str) -> list[ipaddress.IPv4Network]:
    out = []
    for part in filter(None, (p.strip() for p in s.split(","))):
        out.append(ipaddress.ip_network(part, strict=False))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", type=Path, help="FortiGate configuration backup (.conf)")
    ap.add_argument("--ot-subnets", default="", help="Comma-separated OT CIDRs (bridge / engine-room networks)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    try:
        text = args.config.read_text(encoding="utf-8", errors="replace")
        ot = _parse_subnets(args.ot_subnets)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    root, meta = parse_config(text)
    findings = audit(root, meta, ot)

    if args.json:
        print(json.dumps({"file": str(args.config), "hostname": _hostname(root),
                          "findings": [asdict(x) for x in findings]}, indent=2))
    else:
        print(f"FortiGate audit: {args.config}  (host: {_hostname(root) or 'n/a'})")
        print("-" * 72)
        if not findings:
            print("No findings.")
        for x in findings:
            print(f"[{x.severity:<8}] {x.id}  {x.title}\n            {x.detail}\n            -> {x.remediation}")
            if x.reference:
                print(f"            ref: {x.reference}")
        counts = {s: sum(1 for x in findings if x.severity == s) for s in SEVERITY_ORDER}
        print("-" * 72)
        print("  ".join(f"{k}:{v}" for k, v in counts.items()))

    return 1 if any(SEVERITY_ORDER[x.severity] >= 3 for x in findings) else 0


def _hostname(root: Node) -> str | None:
    g = _block(root, "system global")
    return g.get("hostname") if g else None


if __name__ == "__main__":
    sys.exit(main())
