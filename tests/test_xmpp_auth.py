"""Tests for plaintext XMPP SASL PLAIN credential detection."""

import base64
import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_xmpp_auth


def _plain_b64(user: str, password: str, authzid: str = "") -> bytes:
    return base64.b64encode(f"{authzid}\x00{user}\x00{password}".encode())


def test_parse_xmpp_auth():
    stanza = (
        b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">'
        + _plain_b64("hub", "pass123")
        + b"</auth>"
    )
    assert parse_xmpp_auth(stanza, 5222) == "XMPP SASL PLAIN"
    assert parse_xmpp_auth(stanza, 5223) is None

    single_q = (
        b"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>"
        + _plain_b64("bot", "tok99")
        + b"</auth>"
    )
    assert parse_xmpp_auth(single_q, 5222) == "XMPP SASL PLAIN"


def test_xmpp_non_plain_or_empty_ignored():
    scram = b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="SCRAM-SHA-256">biwsbj11c2VyLHI9MTIz</auth>'
    assert parse_xmpp_auth(scram, 5222) is None

    ext = b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="EXTERNAL">=</auth>'
    assert parse_xmpp_auth(ext, 5222) is None

    empty_pw = b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">' + _plain_b64("hub", "") + b"</auth>"
    assert parse_xmpp_auth(empty_pw, 5222) is None

    bad_b64 = b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">not!base64</auth>'
    assert parse_xmpp_auth(bad_b64, 5222) is None


def test_pcap_xmpp_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "xmpp-bridge-secret-4410"
    b64 = _plain_b64("bridge", secret)
    part1 = b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">' + b64[:8]
    part2 = b64[8:] + b"</auth>"
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54100, dport=5222, seq=1, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54100, dport=5222, seq=1 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=54101, dport=5222, seq=10, flags="PA")
        / Raw(load=part1 + part2),
    ]
    pcap = tmp_path / "xmpp_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert b64.decode() not in raw_json
    assert any("XMPP SASL PLAIN" in f["detail"] for f in dev.findings if f["severity"] == "high")
