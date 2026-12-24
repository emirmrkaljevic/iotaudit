"""Tests for plaintext SOCKS5 RFC 1929 username/password detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_socks5_auth


def _socks5_auth(user: bytes, passwd: bytes) -> bytes:
    return bytes([0x01, len(user)]) + user + bytes([len(passwd)]) + passwd


def test_parse_socks5_auth():
    pkt = _socks5_auth(b"camuser", b"campass123")
    assert parse_socks5_auth(pkt, 1080) == "SOCKS5 username and password"
    assert parse_socks5_auth(pkt, 8080) is None


def test_socks5_invalid_and_empty_ignored():
    # Wrong subnegotiation version (initial greeting 0x05 0x01 0x02)
    assert parse_socks5_auth(b"\x05\x01\x02", 1080) is None
    # Empty username or password
    assert parse_socks5_auth(_socks5_auth(b"", b"secret"), 1080) is None
    assert parse_socks5_auth(_socks5_auth(b"user", b""), 1080) is None
    # Trailing garbage fails exact framing check
    assert parse_socks5_auth(_socks5_auth(b"user", b"pass") + b"extra", 1080) is None
    # Control characters rejected
    assert parse_socks5_auth(_socks5_auth(b"user\x00", b"pass"), 1080) is None


def test_pcap_socks5_ipv4_ipv6_never_stores_secret(tmp_path):
    user = "socks-user-991"
    secret = "socks-secret-7733"
    payload = _socks5_auth(user.encode(), secret.encode())
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=52000, dport=1080, seq=1, flags="PA")
        / Raw(load=payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=52001, dport=1080, seq=1, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "socks5_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert user not in raw_json
    assert secret not in raw_json
    assert any("SOCKS5 username and password" in f["detail"] for f in dev.findings if f["severity"] == "high")
