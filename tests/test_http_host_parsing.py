"""Host header edge cases in plaintext HTTP: ports, IPv6 literals, a trailing
dot, IP-only hosts and firmware that ends header lines with a bare LF."""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, host_name, parse_http_host
from iotaudit.profiles import load_profiles

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
CLOUD = "47.1.2.3"


def _req(host_line: bytes, eol: bytes = b"\r\n") -> bytes:
    return eol.join([b"GET /status HTTP/1.1", host_line, b"User-Agent: fw/1.0", b"", b""])


def test_host_name_strips_port_and_trailing_dot():
    assert host_name("Api.Example.NET:8080") == "api.example.net"
    assert host_name("api.example.net.") == "api.example.net"
    assert host_name("api.example.net.:80") == "api.example.net"


def test_host_name_ignores_ip_literals_and_empty_values():
    assert host_name("192.0.2.7") is None
    assert host_name("192.0.2.7:8080") is None
    assert host_name("[2001:db8::1]:80") is None
    assert host_name("[2001:db8::1]") is None
    assert host_name("2001:db8::1") is None
    assert host_name("") is None
    assert host_name(None) is None
    assert host_name(":80") is None


def test_parse_http_host_cases():
    assert parse_http_host(_req(b"Host: cloud.example.com:8080")) == "cloud.example.com"
    assert parse_http_host(_req(b"host:cloud.example.com", eol=b"\n")) == "cloud.example.com"
    assert parse_http_host(_req(b"Host: [2001:db8::1]:80")) == ""
    assert parse_http_host(_req(b"X-Other: 1")) == ""
    assert parse_http_host(b"\x16\x03\x01\x00") is None


def test_host_in_the_body_is_not_read_as_a_header():
    payload = b"POST /up HTTP/1.1\r\nContent-Length: 30\r\n\r\nHost: injected.example.org\r\n"
    assert parse_http_host(payload) == ""


def _analyze(tmp_path, host_line: bytes, eol: bytes = b"\r\n"):
    pkt = (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD) / TCP(sport=40000, dport=80, flags="PA")
           / Raw(_req(host_line, eol)))
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(pkt))])
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return {d["ip"]: d for d in dev["destinations"]}[CLOUD], dev


def test_ipv6_literal_host_does_not_become_a_domain(tmp_path):
    dest, _ = _analyze(tmp_path, b"Host: [2001:db8::1]:8080")
    assert dest["domains"] == []


def test_trailing_dot_host_still_matches_a_profile(tmp_path):
    dest, dev = _analyze(tmp_path, b"Host: a1.tuyaeu.com.")
    assert dest["domains"] == ["a1.tuyaeu.com"]
    tuya = next(p for p in load_profiles() if p["id"] == "tuya-generic")
    assert dev["profile"] == tuya["name"]


def test_lf_only_request_keeps_its_host(tmp_path):
    dest, _ = _analyze(tmp_path, b"Host: fw.example.com", eol=b"\n")
    assert dest["domains"] == ["fw.example.com"]
