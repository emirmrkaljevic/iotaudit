"""Saved audits with a field of the wrong type give a short error, not a traceback."""

from __future__ import annotations

import copy
import json

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main

DEV = "192.0.2.10"


@pytest.fixture
def audit(tmp_path):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), [Ether() / IP(src=DEV, dst="203.0.113.5") / TCP(sport=40000, dport=443)
                       / Raw(b"\x16\x03\x01" + b"a" * 40),
            Ether() / IP(src=DEV, dst="192.0.2.1") / UDP(sport=5000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))])
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV,
                 "--out", str(tmp_path / "r.html")]) == 0
    return json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))


def _write(tmp_path, data, name="bad.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _commands(path, good):
    return [
        ["report", path, "--pdf", "--out", path + ".pdf"],
        ["report", path, "--redact", "--out", path + ".html"],
        ["export", path],
        ["export", path, "--format", "csv"],
        ["export", path, "--format", "md"],
        ["diff", path, good],
        ["diff", good, path],
        ["export", good, "--compare", path],
        ["profile", "export", path, "1"],
    ]


BAD = [
    ("findings", 5, "findings must be a list"),
    ("open_ports", True, "open_ports must be a list"),
    ("dns_queries", {"a": 1}, "dns_queries must be a list"),
    ("destinations", 5, "destinations must be a list"),
    ("known_issue_hints", "x", "known_issue_hints must be a list"),
    ("ipv6", None, "ipv6 must be an object"),
    ("ipv6", 5, "ipv6 must be an object"),
    ("device_type", [], "device_type must be an object"),
    ("ip", [], "ip must be a string"),
    ("mac", 5, "mac must be a string"),
]


@pytest.mark.parametrize(("key", "value", "message"), BAD)
def test_wrong_field_type_gives_short_error(audit, tmp_path, capsys, key, value, message):
    good = _write(tmp_path, audit, "good.json")
    data = copy.deepcopy(audit)
    data[0][key] = value
    path = _write(tmp_path, data)
    capsys.readouterr()
    for cmd in _commands(path, good):
        rc = main(cmd)
        err = capsys.readouterr().err
        assert rc != 0, cmd
        assert "Traceback" not in err, cmd
        assert f"device 1: {message}" in err, (cmd, err)


def test_valid_saved_audit_still_works(audit, tmp_path):
    good = _write(tmp_path, audit, "good.json")
    assert main(["report", good, "--redact", "--out", str(tmp_path / "ok.html")]) == 0
    assert main(["export", good]) == 0
    assert main(["diff", good, good]) == 0
    assert main(["profile", "export", good, "1"]) == 0


def test_null_fields_other_than_ipv6_are_still_accepted(audit, tmp_path):
    data = copy.deepcopy(audit)
    for key in ("findings", "destinations", "mac", "series_total", "device_type"):
        data[0][key] = None
    path = _write(tmp_path, data)
    assert main(["export", path]) == 0
    assert main(["diff", path, path]) == 0
