"""Both audited devices see IPv6 traffic between them."""

import base64
import json

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector

CAMERA = "192.0.2.10"
PHONE = "192.0.2.20"
CAM6 = "2001:db8::10"
PHONE6 = "2001:db8::20"
MAC = {CAMERA: "02:00:00:00:00:01", PHONE: "02:00:00:00:00:02"}
V4 = {CAM6: CAMERA, PHONE6: PHONE}


def _v6(layer, src=PHONE6, dst=CAM6):
    mac = MAC.get(V4.get(src), "02:00:00:00:00:03")
    p = Ether(bytes(Ether(src=mac, dst="02:00:00:00:00:09") / IPv6(src=src, dst=dst) / layer))
    p.time = 1700000000
    return p


def _devices(packets, focus=None):
    col = Collector(focus)
    for ip, mac in MAC.items():
        base = Ether(src=mac, dst="02:00:00:00:00:09") / IP(src=ip, dst="198.51.100.1") / UDP(sport=40000, dport=8000)
        col.add(Ether(bytes(base)))
    # Each device sends discovery traffic over IPv6, which ties its address to its MAC.
    for addr in (CAM6, PHONE6):
        col.add(_v6(UDP(sport=7000, dport=7001) / Raw(b"discovery"), src=addr, dst="ff02::1"))
    for p in packets:
        col.add(p)
    return {d.ip: to_dict(d) for d in build_devices(col)}


@pytest.mark.parametrize("focus", [None, [CAMERA, PHONE], [CAMERA]])
@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_ipv6_receiver_counts_traffic(focus, proto):
    layer = TCP(sport=51000, dport=8080, flags="PA") if proto == "tcp" else UDP(sport=51000, dport=8080)
    incoming = _v6(layer / Raw(b"x" * 100))
    devices = _devices([incoming], focus)
    peers = {p["ip"]: p for p in devices[CAMERA]["lan_peers"]}
    assert PHONE6 in peers
    assert peers[PHONE6]["bytes_in"] == len(incoming[IPv6])
    assert peers[PHONE6]["packets_in"] == 1
    assert peers[PHONE6]["bytes_out"] == 0
    if PHONE in devices:
        sent = {p["ip"]: p for p in devices[PHONE]["lan_peers"]}[CAM6]
        assert sent["bytes_out"] == len(incoming[IPv6])
        assert sent["packets"] == 1
        assert sent["bytes_in"] == 0


def test_ipv6_bidirectional_traffic_is_counted_once():
    first = _v6(UDP(sport=51000, dport=8080) / Raw(b"request"))
    second = _v6(UDP(sport=8080, dport=51000) / Raw(b"response"), src=CAM6, dst=PHONE6)
    devices = _devices([first, second])
    camera = next(p for p in devices[CAMERA]["lan_peers"] if p["ip"] == PHONE6)
    phone = next(p for p in devices[PHONE]["lan_peers"] if p["ip"] == CAM6)
    assert (camera["bytes_in"], camera["bytes_out"]) == (len(first[IPv6]), len(second[IPv6]))
    assert (phone["bytes_in"], phone["bytes_out"]) == (len(second[IPv6]), len(first[IPv6]))
    assert camera["packets_in"] == phone["packets_in"] == 1


def test_ipv6_received_login_is_reported_without_secret():
    token = base64.b64encode(b"user:example-password").decode()
    data = f"GET / HTTP/1.1\r\nHost: device.example\r\nAuthorization: Basic {token}\r\n\r\n".encode()
    devices = _devices([_v6(TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(data))])
    camera = [f["title"] for f in devices[CAMERA]["findings"]]
    phone = [f["title"] for f in devices[PHONE]["findings"]]
    assert camera.count("Credentials received unencrypted") == 1
    assert "Credentials sent unencrypted" not in camera
    assert "Credentials sent unencrypted" in phone
    assert "Credentials received unencrypted" not in phone
    assert "example-password" not in json.dumps(devices)


def test_ipv6_multicast_and_external_peers_keep_existing_attribution():
    multicast = _v6(UDP(sport=5353, dport=5354) / Raw(b"hello"), dst="ff02::1")
    external = _v6(UDP(sport=51000, dport=8080) / Raw(b"hello"), src="2001:db8:ffff::1", dst=CAM6)
    devices = _devices([multicast, external])
    assert any(d["ip"] == "2001:db8:ffff::1" and d["packets_in"] == 1
               for d in devices[CAMERA]["destinations"])
    assert not any(d["ip"] == "ff02::1"
                   for d in devices[PHONE]["lan_peers"] + devices[PHONE]["destinations"])
    assert not any(d["ip"] == "2001:db8:ffff::1"
                   for d in devices[PHONE]["lan_peers"] + devices[PHONE]["destinations"])
