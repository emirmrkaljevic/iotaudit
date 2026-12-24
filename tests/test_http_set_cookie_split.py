"""Tests for HTTP Set-Cookie responses split across TCP segments."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap


def test_http_set_cookie_split_ipv4_and_ipv6(tmp_path):
    secret = "split-session-token-9911"
    part1 = b"HTTP/1.1 200 OK\r\nServer: CameraWeb/1.0\r\nContent-Type: text/html\r\n"
    part2 = b"Set-Cookie: PHPSESSID=" + secret.encode() + b"; Path=/; HttpOnly\r\n\r\n"
    pkts = [
        # IPv4 outbound response from device split across two segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=80, dport=54100, seq=100, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=80, dport=54100, seq=100 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 outbound response split across two segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::40")
        / TCP(sport=8080, dport=54101, seq=200, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::40")
        / TCP(sport=8080, dport=54101, seq=200 + len(part1), flags="PA")
        / Raw(load=part2),
    ]
    pcap = tmp_path / "set_cookie_split.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("HTTP Set-Cookie" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_http_set_cookie_split_inbound_to_device(tmp_path):
    secret = "inbound-hub-cookie-7722"
    part1 = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    part2 = b"Set-Cookie: auth_token=" + secret.encode() + b"; Path=/\r\n\r\n"
    pkts = [
        # Establish device presence talking to remote HTTP server
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="203.0.113.10")
        / TCP(sport=54200, dport=80, seq=1, flags="PA")
        / Raw(load=b"GET /login HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
        # Split response sent from remote server to device
        Ether(src="00:03:93:00:00:01", dst="d8:1f:12:00:00:01")
        / IP(src="203.0.113.10", dst="192.168.0.50")
        / TCP(sport=80, dport=54200, seq=500, flags="PA")
        / Raw(load=part1),
        Ether(src="00:03:93:00:00:01", dst="d8:1f:12:00:00:01")
        / IP(src="203.0.113.10", dst="192.168.0.50")
        / TCP(sport=80, dport=54200, seq=500 + len(part1), flags="PA")
        / Raw(load=part2),
    ]
    pcap = tmp_path / "set_cookie_inbound_split.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("HTTP Set-Cookie" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_http_set_cookie_split_gap_dropped(tmp_path):
    part1 = b"HTTP/1.1 200 OK\r\nServer: CameraWeb/1.0\r\n"
    part2 = b"Set-Cookie: PHPSESSID=gap-token-3344; Path=/\r\n\r\n"
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=80, dport=54300, seq=100, flags="PA")
        / Raw(load=part1),
        # Gap of 20 missing bytes drops the pending response
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=80, dport=54300, seq=100 + len(part1) + 20, flags="PA")
        / Raw(load=part2),
    ]
    pcap = tmp_path / "set_cookie_gap.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    assert not any("HTTP Set-Cookie" in f["detail"] for f in dev.findings)
