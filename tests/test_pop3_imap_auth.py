"""Plaintext POP3 and IMAP credential detection."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_imap_auth, parse_pop3_auth
from iotaudit.report import render_html

DEV = "192.0.2.10"
MAIL = "203.0.113.45"


@pytest.fixture(autouse=True)
def _mail_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = MAIL, dport: int, sport: int = 52400) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=1, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_parse_pop3_and_imap_unit():
    assert parse_pop3_auth(b"PASS s3cr3t\r\n", 110) == "POP3 password"
    assert parse_pop3_auth(b"PASS   \r\n", 110) is None
    assert parse_pop3_auth(b"PASS s3cr3t\r\n", 995) is None
    assert parse_imap_auth(b"A001 LOGIN alerts mypass\r\n", 143) == "IMAP LOGIN"
    assert parse_imap_auth(b"A002 AUTHENTICATE PLAIN\r\n", 143) == "IMAP AUTHENTICATE PLAIN"
    assert parse_imap_auth(b"A003 AUTHENTICATE XOAUTH2\r\n", 143) is None
    assert parse_imap_auth(b"A001 LOGIN alerts mypass\r\n", 993) is None


def test_pop3_pass_is_flagged_as_plaintext_without_storing_secret():
    secret = "pop3-mailbox-secret-21"
    col = Collector({DEV})
    _send(col, f"USER printer\r\nPASS {secret}\r\n".encode(), dport=110)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "POP3 password" in creds[0]["detail"]
    assert dev.destinations[MAIL].encrypted is False
    assert secret not in render_html([to_dict(dev)])


def test_imap_login_over_ipv6_is_flagged_without_storing_secret():
    secret = "imap-alert-secret-34"
    col = Collector({DEV})
    _send(col, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", dport=80, sport=52401)
    col.add(Ether(src="02:00:00:00:00:10") / IPv6(src="2001:db8::10", dst="2001:db8:1::25")
            / TCP(sport=52402, dport=143, seq=1, flags="PA")
            / Raw(f"a1 LOGIN cam {secret}\r\n".encode()))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert any("IMAP LOGIN" in c["detail"] for c in creds)
    assert secret not in render_html([to_dict(dev)])
