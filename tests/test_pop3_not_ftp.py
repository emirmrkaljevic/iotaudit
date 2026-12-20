"""A POP3 login on port 110 is reported as POP3, not also as FTP."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_ftp_auth

DEV = "192.0.2.10"
CLOUD = "203.0.113.40"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _methods(payload: bytes, dport: int, *, to_device: bool = False) -> tuple[set[str], set[str]]:
    col = Collector({DEV})
    src, dst = (CLOUD, DEV) if to_device else (DEV, CLOUD)
    col.add(Ether() / IP(src=src, dst=dst)
            / TCP(sport=51000, dport=dport, seq=1, flags="PA") / Raw(payload))
    dev = build_devices(col, None)[0]
    sent: set[str] = set()
    received: set[str] = set()
    for d in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        sent |= d.plaintext_auth
        received |= d.plaintext_auth_in
    return sent, received


def test_parse_ftp_auth_ignores_pop3_port():
    assert parse_ftp_auth(b"USER a\r\nPASS s3cret\r\n", 110) is None
    assert parse_ftp_auth(b"USER a\r\nPASS s3cret\r\n", 21) == "FTP password"
    assert parse_ftp_auth(b"USER a\r\nPASS s3cret\r\n", 2121) == "FTP password"
    assert parse_ftp_auth(b"USER a\r\nPASS s3cret\r\n", 2100) == "FTP password"


def test_pop3_user_and_pass_in_one_segment_is_only_pop3():
    sent, _ = _methods(b"USER a\r\nPASS s3cret\r\n", 110)
    assert sent == {"POP3 password"}


def test_pop3_login_sent_to_device_is_only_pop3():
    _, received = _methods(b"USER a\r\nPASS s3cret\r\n", 110, to_device=True)
    assert received == {"POP3 password"}


def test_ftp_login_is_still_ftp():
    sent, _ = _methods(b"USER a\r\nPASS s3cret\r\n", 21)
    assert sent == {"FTP password"}


def test_pop3_finding_does_not_mention_ftp():
    col = Collector({DEV})
    col.add(Ether() / IP(src=DEV, dst=CLOUD)
            / TCP(sport=51000, dport=110, seq=1, flags="PA") / Raw(b"USER a\r\nPASS s3cret\r\n"))
    dev = build_devices(col, None)[0]
    creds = [f for f in dev.findings if f["title"] == "Credentials sent unencrypted"]
    assert len(creds) == 1
    assert "FTP" not in creds[0]["detail"]
    assert creds[0]["evidence"]["methods"] == ["POP3 password"]
    assert "s3cret" not in str(to_dict(dev))
