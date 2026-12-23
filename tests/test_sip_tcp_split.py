"""SIP over TCP: requests split across segments, and SIP OPTIONS not labelled as HTTP."""

from __future__ import annotations

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_http_auth_scheme

SECRET = "sip-split-secret-4411"


def _sip(method: bytes = b"REGISTER", transport: bytes = b"TCP") -> bytes:
    return (
        method + b" sip:pbx.example SIP/2.0\r\n"
        b"Via: SIP/2.0/" + transport + b" 192.0.2.10:5060\r\n"
        b'Authorization: Digest username="intercom", response="' + SECRET.encode() + b'"\r\n'
        b"Content-Length: 0\r\n\r\n"
    )


def _segments(payload: bytes, cuts: list[int], *, sport: int, dport: int, v6: bool = False,
              src: str | None = None, dst: str | None = None, seq: int = 1000) -> list:
    parts = []
    prev = 0
    for c in cuts + [len(payload)]:
        parts.append(payload[prev:c])
        prev = c
    pkts = []
    for part in parts:
        eth = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        if v6:
            ip = IPv6(src=src or "2001:db8::10", dst=dst or "2001:db8::20")
        else:
            ip = IP(src=src or "192.0.2.10", dst=dst or "198.51.100.20")
        pkts.append(eth / ip / TCP(sport=sport, dport=dport, flags="PA", seq=seq) / Raw(load=part))
        seq += len(part)
    return pkts


def _kinds(tmp_path, pkts, dev_ip, focus=None):
    pcap = tmp_path / "sip.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == dev_ip)
    kinds = set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        kinds |= dd.plaintext_auth | dd.plaintext_auth_in
    return dev, kinds, json.dumps(to_dict(dev))


def test_sip_options_is_not_labelled_http():
    assert parse_http_auth_scheme(_sip(b"OPTIONS")) is None
    http = b"OPTIONS / HTTP/1.1\r\nHost: cam.example\r\nAuthorization: Digest username=x\r\n\r\n"
    assert parse_http_auth_scheme(http) == "HTTP Digest"


def test_sip_options_over_tcp_reports_only_sip(tmp_path):
    dev, kinds, raw = _kinds(tmp_path, _segments(_sip(b"OPTIONS"), [], sport=50300, dport=5060), "192.0.2.10")
    assert kinds == {"SIP Digest"}
    assert SECRET not in raw


def test_sip_tcp_split_ipv4(tmp_path):
    for cuts in ([12], [40], [12, 40, 90]):
        dev, kinds, raw = _kinds(tmp_path, _segments(_sip(), cuts, sport=50300, dport=5060), "192.0.2.10")
        assert "SIP Digest" in kinds, cuts
        assert SECRET not in raw
        assert any("SIP Digest" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_sip_tcp_split_ipv6(tmp_path):
    pkts = _segments(_sip(b"INVITE"), [30], sport=50301, dport=5060)
    pkts += _segments(_sip(b"INVITE"), [25, 70], sport=50302, dport=5060, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts, "192.0.2.10")
    assert "SIP Digest" in kinds
    assert SECRET not in raw


def test_sip_tcp_split_sent_to_device(tmp_path):
    # A phone on the LAN registers with the device's own SIP server.
    pkts = _segments(_sip(), [35], sport=50303, dport=5060, src="192.0.2.77", dst="192.0.2.10")
    _dev, kinds, raw = _kinds(tmp_path, pkts, "192.0.2.10", focus={"192.0.2.10"})
    assert "SIP Digest" in kinds
    assert SECRET not in raw


def test_sip_tcp_split_with_retransmission_and_gap(tmp_path):
    payload = _sip()
    pkts = _segments(payload, [40], sport=50304, dport=5060)
    resent = pkts[0].copy()
    _dev, kinds, _raw = _kinds(tmp_path, [pkts[0], resent, pkts[1]], "192.0.2.10")
    assert "SIP Digest" in kinds
    # Missing middle segment: nothing is joined across the gap.
    gap = _segments(payload, [20, 40], sport=50305, dport=5060)
    _dev, kinds, _raw = _kinds(tmp_path, [gap[0], gap[2]], "192.0.2.10")
    assert "SIP Digest" not in kinds


def test_http_options_split_still_http(tmp_path):
    http = b"OPTIONS / HTTP/1.1\r\nHost: cam.example\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n"
    _dev, kinds, _raw = _kinds(tmp_path, _segments(http, [15], sport=50306, dport=80), "192.0.2.10")
    assert kinds == {"HTTP Basic"}
