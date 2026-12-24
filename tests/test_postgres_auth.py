"""Tests for plaintext PostgreSQL PasswordMessage detection."""

import json
import struct

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_postgres_auth


def _pg_password_msg(password: bytes) -> bytes:
    body = password + b"\x00"
    return b"p" + struct.pack("!I", 4 + len(body)) + body


def test_parse_postgres_cleartext_password():
    msg = _pg_password_msg(b"home-hub-db-pass")
    assert parse_postgres_auth(msg, 5432) == "PostgreSQL cleartext password"
    assert parse_postgres_auth(msg, 8080) is None


def test_postgres_md5_scram_and_empty_ignored():
    md5_hash = b"md5" + b"0123456789abcdef0123456789abcdef"
    assert parse_postgres_auth(_pg_password_msg(md5_hash), 5432) is None

    # SCRAM-SHA-256 SASLInitialResponse (contains internal NUL after mechanism)
    scram_init = b"SCRAM-SHA-256\x00" + struct.pack("!I", 12) + b"n,,n=,r=abcd"
    scram_msg = b"p" + struct.pack("!I", 4 + len(scram_init)) + scram_init
    assert parse_postgres_auth(scram_msg, 5432) is None

    # SCRAM SASLResponse (not NUL-terminated)
    scram_resp = b"c=biws,r=nonce123,p=proof456"
    scram_resp_msg = b"p" + struct.pack("!I", 4 + len(scram_resp)) + scram_resp
    assert parse_postgres_auth(scram_resp_msg, 5432) is None

    # Empty password
    assert parse_postgres_auth(_pg_password_msg(b""), 5432) is None


def test_pcap_postgres_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "pg-secret-recorder-4411"
    msg = _pg_password_msg(secret.encode())
    part1, part2 = msg[:7], msg[7:]
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=51000, dport=5432, seq=10, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=51000, dport=5432, seq=10 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=51001, dport=5432, seq=100, flags="PA")
        / Raw(load=msg),
    ]
    pcap = tmp_path / "postgres_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("PostgreSQL cleartext password" in f["detail"] for f in dev.findings if f["severity"] == "high")
