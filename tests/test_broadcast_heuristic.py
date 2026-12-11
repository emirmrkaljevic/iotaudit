"""Only addresses inside home LAN ranges are treated as a /24 broadcast when
they end in .255. A cloud server can sit on x.y.z.255, and its traffic must be
graded like any other internet destination."""

from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, is_broadcast_or_multicast

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
CLOUD = "3.120.1.255"


def _analyze(tmp_path, packets):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def test_home_lan_dot_255_is_still_a_broadcast():
    assert is_broadcast_or_multicast("192.168.1.255")
    assert is_broadcast_or_multicast("10.0.0.255")
    assert is_broadcast_or_multicast("172.16.5.255")
    assert is_broadcast_or_multicast("255.255.255.255")
    assert is_broadcast_or_multicast("0.0.0.0")
    assert is_broadcast_or_multicast("224.0.0.251")
    assert is_broadcast_or_multicast("ff02::fb")


def test_public_dot_255_is_an_ordinary_host():
    assert not is_broadcast_or_multicast(CLOUD)
    assert not is_broadcast_or_multicast("203.0.113.255")
    assert not is_broadcast_or_multicast("198.51.100.255")
    assert not is_broadcast_or_multicast("192.168.1.20")
    assert not is_broadcast_or_multicast("2001:db8::255")
    assert not is_broadcast_or_multicast("not-an-ip")


def test_plaintext_http_to_a_dot_255_cloud_host_is_graded(tmp_path):
    req = b"GET /upload HTTP/1.1\r\nHost: api.example.net\r\n\r\n"
    pkt = (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
           / TCP(sport=40000, dport=80, flags="PA") / Raw(req))
    dev = _analyze(tmp_path, [pkt])
    dests = {d["ip"]: d for d in dev["destinations"]}
    assert CLOUD in dests
    assert "api.example.net" in dests[CLOUD]["domains"]
    assert not any(b["ip"] == CLOUD for b in dev.get("broadcasts") or [])
    assert any("plaintext" in (f["title"] + f["detail"]).lower() for f in dev["findings"])


def test_lan_broadcast_on_dot_255_stays_out_of_destinations(tmp_path):
    pkt = (Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src=DEV, dst="192.168.0.255")
           / UDP(sport=6667, dport=6667) / Raw(b"x" * 40))
    dev = _analyze(tmp_path, [pkt])
    assert not dev["destinations"]
    assert any(b["ip"] == "192.168.0.255" for b in dev["broadcasts"])
