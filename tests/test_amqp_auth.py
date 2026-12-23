"""Tests for plaintext AMQP 0-9-1 credential detection."""

import json
import struct

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_amqp_auth


def _start_ok(mechanism: bytes, response: bytes, props: bytes = b"") -> bytes:
    body = (
        struct.pack("!HH", 10, 11)
        + struct.pack("!I", len(props))
        + props
        + bytes([len(mechanism)])
        + mechanism
        + struct.pack("!I", len(response))
        + response
        + b"\x05en_US"
    )
    return b"\x01\x00\x00" + struct.pack("!I", len(body)) + body + b"\xce"


def test_parse_amqp_plain_and_amqplain():
    plain = _start_ok(b"PLAIN", b"\x00homebridge\x00amqp-pw-123")
    assert parse_amqp_auth(plain, 5672) == "AMQP PLAIN"

    amqplain = _start_ok(b"AMQPLAIN", b"\x05LOGINS\x00\x00\x00\x04user\x08PASSWORDS\x00\x00\x00\x06secret")
    assert parse_amqp_auth(amqplain, 5672) == "AMQP AMQPLAIN"


def test_amqp_external_empty_or_other_port_ignored():
    ext = _start_ok(b"EXTERNAL", b"")
    assert parse_amqp_auth(ext, 5672) is None

    empty_pw = _start_ok(b"PLAIN", b"\x00guest\x00")
    assert parse_amqp_auth(empty_pw, 5672) is None

    plain = _start_ok(b"PLAIN", b"\x00user\x00secret")
    assert parse_amqp_auth(plain, 5671) is None


def test_pcap_amqp_plain_ipv4_ipv6_never_stores_secret(tmp_path):
    secret = "amqp-super-secret-3344"
    payload = _start_ok(b"PLAIN", b"\x00sensorhub\x00" + secret.encode())
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=50500, dport=5672, flags="PA")
        / Raw(load=payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::30")
        / TCP(sport=50501, dport=5672, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "amqp.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert "sensorhub" not in raw_json
    assert any("AMQP PLAIN" in f["detail"] for f in dev.findings if f["severity"] == "high")
