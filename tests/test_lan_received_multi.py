"""Both ends of a local connection see the traffic when several devices are audited."""

import base64
import json

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector
from iotaudit.cli import main

CAMERA = "192.0.2.10"
PHONE = "192.0.2.20"


def _packet(layer, src=PHONE, dst=CAMERA):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / layer
    p = Ether(bytes(p))
    p.time = 1700000000
    return p


def _login():
    token = base64.b64encode(b"user:example-password").decode()
    return (f"GET / HTTP/1.1\r\nHost: device.example\r\nAuthorization: Basic {token}\r\n\r\n").encode()


def _collect(packets, focus):
    col = Collector(focus)
    for p in packets:
        col.add(p)
    return {d.ip: to_dict(d) for d in build_devices(col)}


@pytest.mark.parametrize("focus", [None, [CAMERA, PHONE], [CAMERA]])
@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_received_local_data_is_counted(focus, proto):
    layer = TCP(sport=51000, dport=8080, flags="PA") if proto == "tcp" else UDP(sport=51000, dport=8080)
    incoming = _packet(layer / Raw(b"x" * 200))
    reverse = TCP(sport=8080, dport=51000, flags="A") if proto == "tcp" else UDP(sport=8080, dport=51000)
    outgoing = _packet(reverse, src=CAMERA, dst=PHONE)
    devices = _collect([incoming, outgoing], focus)
    peer = devices[CAMERA]["lan_peers"][0]
    assert peer["ip"] == PHONE
    assert peer["bytes_in"] == len(incoming[IP])
    assert peer["packets_in"] == 1
    assert peer["bytes_out"] == len(outgoing[IP])
    assert peer["ports"] == [51000]
    if focus != [CAMERA]:
        other = devices[PHONE]["lan_peers"][0]
        assert other["bytes_in"] == len(outgoing[IP])
        assert other["packets_in"] == 1
        assert other["bytes_out"] == len(incoming[IP])


@pytest.mark.parametrize("focus", [None, [CAMERA, PHONE], [CAMERA]])
@pytest.mark.parametrize("kind", ["http", "split-http", "ftp"])
def test_receiver_gets_unencrypted_login_finding(focus, kind):
    data = _login()
    if kind == "http":
        packets = [_packet(TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(data))]
    elif kind == "split-http":
        packets = [
            _packet(TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(data[:30])),
            _packet(TCP(sport=51000, dport=80, seq=31, flags="PA") / Raw(data[30:])),
        ]
    else:
        user = b"USER example\r\n"
        packets = [
            _packet(TCP(sport=51000, dport=21, seq=1, flags="PA") / Raw(user + b"PA")),
            _packet(TCP(sport=51000, dport=21, seq=1 + len(user) + 2, flags="PA")
                    / Raw(b"SS example-password\r\n")),
        ]
    devices = _collect(packets, focus)
    found = [f for f in devices[CAMERA]["findings"] if f["title"] == "Credentials received unencrypted"]
    assert len(found) == 1
    assert found[0]["severity"] == "high"
    assert "example-password" not in json.dumps(devices)
    if PHONE in devices:
        titles = [f["title"] for f in devices[PHONE]["findings"]]
        assert "Credentials sent unencrypted" in titles
        assert "Credentials received unencrypted" not in titles


def test_snmp_community_is_recorded_for_receiver():
    body = bytes.fromhex("02010104076578616d706c65a000")
    snmp = bytes([0x30, len(body)]) + body
    packet = _packet(UDP(sport=51000, dport=161) / Raw(snmp))
    col = Collector(None)
    col.add(packet)
    received = col.lan_flows[(CAMERA, PHONE, 51000, "udp")]
    assert received.plaintext_auth == {"SNMPv2c community string"}


def test_self_and_broadcast_packets_do_not_create_receivers():
    packets = [
        _packet(UDP(sport=7000, dport=7001) / Raw(b"hello"), src=CAMERA, dst=CAMERA),
        _packet(UDP(sport=7000, dport=7001) / Raw(b"hello"), src=PHONE, dst="255.255.255.255"),
        _packet(UDP(sport=7000, dport=7001) / Raw(b"hello"), src=PHONE, dst="224.0.0.251"),
    ]
    col = Collector(None)
    for p in packets:
        col.add(p)
    flows = list(col.flows.values()) + list(col.lan_flows.values())
    assert {f.src for f in flows} == {CAMERA, PHONE}
    assert sum(f.packets for f in flows) == 3
    # Only the existing single outbound record of the self packet exists for the sender side.
    assert all(f.packets_in == 0 for f in flows if f.src == PHONE)


def test_default_cli_analysis_includes_receiving_device(tmp_path):
    capture = tmp_path / "local.pcap"
    wrpcap(str(capture), [_packet(TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(_login()))])
    out = tmp_path / "report.html"
    assert main(["analyze", str(capture), "--no-scan", "--out", str(out)]) == 0
    devices = {d["ip"]: d for d in json.loads(out.with_suffix(".json").read_text())}
    assert set(devices) == {CAMERA, PHONE}
    assert devices[CAMERA]["lan_peers"][0]["bytes_in"] > 0
