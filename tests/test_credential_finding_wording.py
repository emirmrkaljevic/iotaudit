"""Plaintext credential findings read naturally and do not repeat the word credentials."""

from __future__ import annotations

from scapy.all import IP, TCP, Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices
from iotaudit.capture import Collector
from iotaudit.grading import _credential_phrase

DEV = "192.168.0.50"
PEER = "192.168.0.60"


def _tcp(src, dst, sport, dport, payload, seq=1):
    return Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq) / Raw(payload)


def _details(col):
    out = []
    for dev in build_devices(col, None):
        out += [f["detail"] for f in dev.findings if f.get("category") == "credential"]
    return out


def test_phrase_adds_credentials_only_when_missing():
    assert _credential_phrase(["HTTP Basic"]) == "HTTP Basic credentials"
    assert _credential_phrase(["HTTP query credentials"]) == "HTTP query credentials"
    assert _credential_phrase(["FTP password"]) == "FTP password"
    assert _credential_phrase(["HTTP Basic", "HTTP query credentials"]) == (
        "HTTP Basic, HTTP query credentials")


def test_query_credentials_are_not_named_twice():
    col = Collector({DEV})
    col.add(_tcp(DEV, PEER, 40001, 80,
                 b"GET /login?user=admin&password=zzz HTTP/1.1\r\nHost: cam\r\n\r\n"))
    details = _details(col)
    assert details
    assert any("Sent HTTP query credentials without encryption" in d for d in details)
    assert not any("credentials credentials" in d for d in details)
    assert not any("zzz" in d for d in details)


def test_ftp_password_is_not_called_password_credentials():
    col = Collector({DEV})
    col.add(_tcp(DEV, PEER, 40002, 21, b"USER admin\r\nPASS zzz\r\n"))
    details = _details(col)
    assert any("Sent FTP password without encryption" in d for d in details)
    assert not any("password credentials" in d for d in details)


def test_basic_auth_still_says_credentials():
    col = Collector({DEV})
    col.add(_tcp(DEV, PEER, 40003, 80,
                 b"GET / HTTP/1.1\r\nHost: cam\r\nAuthorization: Basic YWRtaW46enp6\r\n\r\n"))
    details = _details(col)
    assert any("Sent HTTP Basic credentials without encryption" in d for d in details)
