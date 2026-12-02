import json
import ipaddress
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fortigate_config_audit as fca  # noqa: E402

SAMPLES = ROOT / "tests" / "samples"
OT = [ipaddress.ip_network("10.50.0.0/16")]


def _ids(path, ot=OT):
    root, meta = fca.parse_config(path.read_text())
    return [f.id for f in fca.audit(root, meta, ot)], fca.audit(root, meta, ot)


def test_parser_nested_blocks():
    root, meta = fca.parse_config((SAMPLES / "vulnerable_vessel.conf").read_text())
    assert meta["config-version"].startswith("FGT60F-7.0.12")
    assert root.children["system global"].get("hostname") == "MT-EXAMPLE-FGT"
    assert root.children["system interface"].entries["wan1"].get_list("allowaccess") == ["ping", "https", "ssh", "http"]
    assert root.children["firewall addrgrp"].entries["OT-ALL"].get_list("member") == ["OT-ENGINE", "ECDIS-1"]


def test_vulnerable_config_findings():
    ids, findings = _ids(SAMPLES / "vulnerable_vessel.conf")
    for expected in ["FG-01", "FG-02", "FG-03", "FG-04", "FG-05", "FG-06", "FG-08", "FG-09", "FG-10", "FG-11", "FG-12", "FG-13"]:
        assert expected in ids, f"missing {expected}"
    # campaign admin is the top finding
    assert findings[0].severity == "CRITICAL" and "itadmin" in findings[0].title
    # disabled policy 12 must not be reported
    assert not any("disabled-old" in f.title for f in findings)
    # only vendor-ams lacks MFA
    fg09 = next(f for f in findings if f.id == "FG-09")
    assert "vendor-ams" in fg09.detail and "master" not in fg09.detail


def test_addrgrp_resolution_hits_ot():
    root, _ = fca.parse_config((SAMPLES / "vulnerable_vessel.conf").read_text())
    nets = fca._addr_networks(root, "OT-ALL")
    assert ipaddress.ip_network("10.50.2.0/24") in nets
    assert ipaddress.ip_network("10.50.1.10/32") in nets


def test_hardened_config_clean():
    ids, findings = _ids(SAMPLES / "hardened_vessel.conf")
    assert all(fca.SEVERITY_ORDER[f.severity] < 3 for f in findings), findings
    assert ids == ["FG-13"]


def test_no_ot_subnets_still_flags_vpn_any():
    ids, _ = _ids(SAMPLES / "vulnerable_vessel.conf", ot=[])
    assert "FG-10" not in ids and "FG-11" in ids


def test_cli_exit_codes_and_json(capsys):
    rc = fca.main([str(SAMPLES / "vulnerable_vessel.conf"), "--ot-subnets", "10.50.0.0/16", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["hostname"] == "MT-EXAMPLE-FGT"
    assert len(out["findings"]) >= 10
    assert fca.main([str(SAMPLES / "hardened_vessel.conf")]) == 0
    assert fca.main([str(SAMPLES / "missing.conf")]) == 2
