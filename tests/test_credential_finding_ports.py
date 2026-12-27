"""Credential findings name the port that carried the credentials, not every port to that address."""

from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices
from iotaudit.capture import Collector

DEV = "192.168.0.50"
PEER = "192.168.0.60"
WAN = "198.51.100.20"


def _tcp(src, dst, sport, dport, payload, seq=1):
    return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq) / Raw(payload)


def _cred(dev):
    return [f for f in dev.findings
            if f.get("category") == "credential" and f["title"] == "Credentials sent unencrypted"]


def test_lan_peer_lists_only_the_port_with_the_login():
    col = Collector({DEV})
    col.add(_tcp(DEV, PEER, 40001, 80,
                 b"GET / HTTP/1.1\r\nHost: cam\r\nAuthorization: Basic YWRtaW46enp6\r\n\r\n"))
    col.add(_tcp(DEV, PEER, 40002, 8080, b"GET /index.html HTTP/1.1\r\nHost: cam\r\n\r\n"))
    col.add(_tcp(DEV, PEER, 40003, 23, b"hello\r\n"))
    dev = next(d for d in build_devices(col, None) if d.ip == DEV)
    found = _cred(dev)
    assert len(found) == 1
    assert "(ports [80])" in found[0]["detail"]
    assert 8080 not in found[0]["evidence"].get("ports", [80])


def test_internet_destination_lists_only_the_port_with_the_login():
    col = Collector({DEV})
    col.add(_tcp(DEV, "8.8.4.4", 40001, 21, b"USER admin\r\nPASS zzz\r\n"))
    col.add(_tcp(DEV, "8.8.4.4", 40002, 443, b"\x16\x03\x01\x00\x10" + b"\x00" * 16))
    dev = next(d for d in build_devices(col, None) if d.ip == DEV)
    found = _cred(dev)
    assert len(found) == 1
    assert "(ports [21])" in found[0]["detail"]


def test_login_to_device_web_page_does_not_list_the_client_port():
    col = Collector()
    # A phone on the LAN logs in to the device's own web page on port 80.
    col.add(_tcp(PEER, DEV, 51000, 80, b"GET /cgi?pwd=zzz HTTP/1.1\r\nHost: dev\r\n\r\n"))
    devs = {d.ip: d for d in build_devices(col, None)}
    found = _cred(devs[PEER])
    assert len(found) == 1
    assert "51000" not in found[0]["detail"]


def test_snmp_community_from_peer_keeps_its_own_finding():
    col = Collector({DEV})
    col.add(Ether() / IP(src=DEV, dst=PEER) / UDP(sport=40000, dport=161) / Raw(
        bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")))
    dev = next(d for d in build_devices(col, None) if d.ip == DEV)
    assert any(f["title"].startswith("SNMP") for f in dev.findings)
