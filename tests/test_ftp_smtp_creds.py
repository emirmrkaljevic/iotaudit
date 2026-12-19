"""Plaintext FTP and SMTP authentication detection without storing secrets."""

from __future__ import annotations

import base64
import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_ftp_auth, parse_smtp_auth
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.40"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = CLOUD, dport: int = 21,
          sport: int = 52000, seq: int = 1) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_parse_ftp_and_smtp_auth_unit():
    assert parse_ftp_auth(b"PASS camera-ftp-secret\r\n", 21) == "FTP password"
    assert parse_ftp_auth(b"USER cam\r\nPASS camera-ftp-secret\r\n", 8021) == "FTP password"
    assert parse_ftp_auth(b"PASS   \r\n", 21) is None
    assert parse_ftp_auth(b"USER cam\r\n", 21) is None
    assert parse_ftp_auth(b"PASS something\r\n", 8080) is None

    assert parse_smtp_auth(b"AUTH PLAIN AHVzZXIAc2VjcmV0\r\n", 587) == "SMTP AUTH PLAIN"
    assert parse_smtp_auth(b"AUTH LOGIN\r\n", 25) == "SMTP AUTH LOGIN"
    assert parse_smtp_auth(b"EHLO cam.local\r\n", 587) is None
    assert parse_smtp_auth(b"AUTH PLAIN AHVzZXIAc2VjcmV0\r\n", 443) is None


def test_ftp_upload_login_to_lan_nas_is_flagged_without_secret():
    secret = "nas-ftp-secret-42"
    col = Collector({DEV})
    _send(col, b"USER cam\r\n", dst="192.168.1.50", dport=21, seq=1)
    _send(col, f"PASS {secret}\r\n".encode(), dst="192.168.1.50", dport=21, seq=11)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "FTP password" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_smtp_auth_plain_to_cloud_is_flagged_without_secret():
    secret = "smtp-alert-secret-77"
    token = base64.b64encode(f"\x00cam@example.test\x00{secret}".encode()).decode()
    col = Collector({DEV})
    _send(col, b"EHLO cam.local\r\n", dport=587, seq=1)
    _send(col, f"AUTH PLAIN {token}\r\n".encode(), dport=587, seq=20)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "SMTP AUTH PLAIN" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert secret not in html and token not in html
