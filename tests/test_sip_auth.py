"""Tests for plaintext SIP credential detection over UDP and TCP."""

import json

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_sip_auth


def test_parse_sip_auth_schemes():
    reg = (
        b"REGISTER sip:pbx.example SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 192.168.0.50:5060\r\n"
        b'Authorization: Digest username="doorbell1", realm="pbx.example", '
        b'nonce="nonce-secret-1", response="deadbeef123456"\r\n\r\n'
    )
    assert parse_sip_auth(reg) == "SIP Digest"

    inv = (
        b"INVITE sip:100@pbx.example SIP/2.0\r\n"
        b"Proxy-Authorization: Basic ZG9vcmJlbGw6c2VjcmV0\r\n\r\n"
    )
    assert parse_sip_auth(inv) == "SIP Basic"

    custom = (
        b"SUBSCRIBE sip:100@pbx.example SIP/2.0\r\n"
        b"Authorization: CustomScheme abc123\r\n\r\n"
    )
    assert parse_sip_auth(custom) == "SIP Authorization"


def test_sip_without_auth_or_non_sip_is_ignored():
    unauth = (
        b"OPTIONS sip:pbx.example SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 192.168.0.50:5060\r\n\r\n"
    )
    assert parse_sip_auth(unauth) is None
    assert parse_sip_auth(b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n") is None


def test_pcap_sip_udp_tcp_ipv4_ipv6_never_stores_secret(tmp_path):
    secret_resp = "resp-hash-never-store-8899"
    udp_payload = (
        b"REGISTER sip:pbx.example SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 192.168.0.50:5060\r\n"
        + f'Authorization: Digest username="intercom", response="{secret_resp}"\r\n\r\n'.encode()
    )
    tcp_payload = (
        b"INVITE sip:200@192.168.0.10 SIP/2.0\r\n"
        b"Proxy-Authorization: Basic aW50ZXJjb206c2VjcmV0\r\n\r\n"
    )
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="203.0.113.20")
        / UDP(sport=5060, dport=5060)
        / Raw(load=udp_payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=50200, dport=5060, flags="PA")
        / Raw(load=tcp_payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / UDP(sport=5060, dport=5060)
        / Raw(load=udp_payload),
    ]
    pcap = tmp_path / "sip.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret_resp not in raw_json
    assert "aW50ZXJjb206c2VjcmV0" not in raw_json
    high_details = [f["detail"] for f in dev.findings if f["severity"] == "high"]
    assert any("SIP Digest" in d for d in high_details)
    assert any("SIP Basic" in d for d in high_details)
