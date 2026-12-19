"""SNMPv1 and SNMPv2c community strings sent in cleartext."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_snmp_community
from iotaudit.report import render_html

DEV = "192.0.2.10"
DEV_MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.40"
TITLE = "SNMP community string sent without encryption"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    n = (len(value).bit_length() + 7) // 8
    return bytes([tag, 0x80 | n]) + len(value).to_bytes(n, "big") + value


def _snmp(version: int, community: bytes, trap: bool = False) -> bytes:
    pdu = _tlv(0xA4 if trap else 0xA0, _tlv(0x02, b"\x01") + _tlv(0x02, b"\x00")
               + _tlv(0x02, b"\x00") + _tlv(0x30, b""))
    return _tlv(0x30, _tlv(0x02, bytes([version])) + _tlv(0x04, community) + pdu)


def _snmpv3() -> bytes:
    header = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x02, b"\x00\x10") + _tlv(0x04, b"\x04"))
    return _tlv(0x30, _tlv(0x02, b"\x03") + header + _tlv(0x04, b"") + _tlv(0x30, b""))


def _udp(col: Collector, payload: bytes, *, src: str, dst: str, sport: int, dport: int,
         src_mac: str = DEV_MAC, v6: bool = False) -> None:
    net = IPv6(src=src, dst=dst) if v6 else IP(src=src, dst=dst)
    col.add(Ether(src=src_mac) / net / UDP(sport=sport, dport=dport) / Raw(payload))


def _snmp_findings(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == TITLE]


def test_parse_snmp_community_unit():
    assert parse_snmp_community(_snmp(0, b"public"), 40000, 161) == "SNMPv1 community string"
    assert parse_snmp_community(_snmp(1, b"private"), 161, 40000) == "SNMPv2c community string"
    assert parse_snmp_community(_snmp(1, b"trapcomm", trap=True), 40000, 162) == "SNMPv2c community string"
    assert parse_snmp_community(_snmp(1, b"x" * 200), 40000, 161) == "SNMPv2c community string"
    assert parse_snmp_community(_snmp(1, b""), 40000, 161) is None
    assert parse_snmp_community(_snmpv3(), 40000, 161) is None
    assert parse_snmp_community(_snmp(1, b"private"), 40000, 80) is None
    assert parse_snmp_community(b"\x30\x80\x02", 40000, 161) is None
    assert parse_snmp_community(b"", 40000, 161) is None


def test_device_query_to_lan_snmp_agent_is_flagged_without_community():
    community = b"lan-community-secret-21"
    col = Collector({DEV})
    _udp(col, _snmp(1, community), src=DEV, dst="192.168.1.30", sport=50000, dport=161)
    dev = build_devices(col, None)[0]
    found = _snmp_findings(dev)
    assert len(found) == 1
    assert found[0]["severity"] == "high"
    assert found[0]["evidence"]["methods"] == ["SNMPv2c community string"]
    assert "local network" in found[0]["detail"]
    assert not [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert community.decode() not in render_html([to_dict(dev)])


def test_reply_from_device_snmp_agent_is_flagged():
    col = Collector({DEV})
    _udp(col, _snmp(0, b"public"), src=DEV, dst=CLOUD, sport=161, dport=40000)
    dev = build_devices(col, None)[0]
    found = _snmp_findings(dev)
    assert len(found) == 1
    assert found[0]["evidence"]["methods"] == ["SNMPv1 community string"]
    assert "local network" not in found[0]["detail"]


def test_query_sent_to_device_snmp_agent_is_flagged():
    col = Collector({DEV})
    _udp(col, _snmp(1, b"public"), src="192.168.1.30", dst=DEV, sport=40000, dport=161,
         src_mac="02:00:00:00:00:30")
    devs = [d for d in build_devices(col, None) if d.ip == DEV]
    assert len(devs) == 1
    assert len(_snmp_findings(devs[0])) == 1


def test_snmpv3_is_not_flagged():
    col = Collector({DEV})
    _udp(col, _snmpv3(), src=DEV, dst="192.168.1.30", sport=50000, dport=161)
    dev = build_devices(col, None)[0]
    assert _snmp_findings(dev) == []


def test_ipv6_snmp_is_flagged():
    community = b"v6-community-secret-32"
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.1")
            / UDP(sport=40000, dport=53) / Raw(b""))
    _udp(col, _snmp(1, community), src="2001:db8::10", dst="2001:db8:1::30", sport=50000, dport=161,
         v6=True)
    devs = [d for d in build_devices(col, None) if d.ip == DEV]
    found = [x for d in devs for x in _snmp_findings(d)]
    assert len(found) == 1
    assert community.decode() not in render_html([to_dict(d) for d in devs])


def test_ipv6_query_to_device_is_flagged():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.1")
            / UDP(sport=40000, dport=53) / Raw(b""))
    # The device's own IPv6 packet links fe80::10 to its MAC.
    _udp(col, b"", src="fe80::10", dst="fe80::1", sport=50000, dport=53, v6=True)
    _udp(col, _snmp(0, b"public"), src="fe80::30", dst="fe80::10", sport=40000, dport=161,
         src_mac="02:00:00:00:00:30", v6=True)
    devs = [d for d in build_devices(col, None) if d.ip == DEV]
    assert len([x for d in devs for x in _snmp_findings(d)]) == 1
