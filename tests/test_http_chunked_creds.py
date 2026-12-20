"""Chunked plaintext HTTP form bodies whose first field is a password."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, _decode_chunked, parse_http_body_creds
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.40"
SECRET = "chunk-secret-pw"
FORM = b"application/x-www-form-urlencoded"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _chunked_post(body: bytes, ctype: bytes = FORM, extra: bytes = b"") -> bytes:
    chunks = b"".join(b"%x\r\n" % len(part) + part + b"\r\n" for part in
                      [body[i:i + 7] for i in range(0, len(body), 7)])
    return (b"POST /login HTTP/1.1\r\nHost: cam.example\r\nContent-Type: " + ctype
            + b"\r\nTransfer-Encoding: chunked\r\n" + extra + b"\r\n" + chunks + b"0\r\n\r\n")


def _auth(col: Collector) -> set[str]:
    dev = build_devices(col, None)[0]
    return set().union(*(d.plaintext_auth for d in
                         list(dev.destinations.values()) + list(dev.lan_peers.values())))


def test_decode_chunked_removes_framing_and_extensions():
    assert _decode_chunked(b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n") == b"hello world"
    assert _decode_chunked(b"5\r\nhel") == b"hel"
    assert _decode_chunked(b"password=abc") == b"password=abc"


def test_chunked_form_with_password_first_is_flagged():
    req = _chunked_post(b"password=" + SECRET.encode() + b"&username=admin")
    assert parse_http_body_creds(req) == "HTTP form credentials"


def test_chunked_form_with_empty_password_is_not_flagged():
    assert parse_http_body_creds(_chunked_post(b"password=&username=admin")) is None


def test_chunked_form_sent_in_one_or_split_segments_is_flagged():
    req = _chunked_post(b"password=" + SECRET.encode() + b"&username=admin")
    body_at = req.index(b"\r\n\r\n") + 4
    for cuts in ([], [body_at], [body_at + 3, body_at + 9]):
        col = Collector({DEV})
        bounds = [0, *cuts, len(req)]
        for start, end in zip(bounds, bounds[1:], strict=False):
            col.add(Ether() / IP(src=DEV, dst=CLOUD)
                    / TCP(sport=51000, dport=80, seq=1 + start, flags="PA") / Raw(req[start:end]))
        dev = build_devices(col, None)[0]
        assert _auth(col) == {"HTTP form credentials"}, cuts
        html = render_html([to_dict(dev)])
        assert SECRET not in html


def test_chunked_form_login_sent_to_device_is_flagged_as_received():
    req = _chunked_post(b"pwd=" + SECRET.encode())
    col = Collector({DEV})
    col.add(Ether() / IP(src="192.0.2.20", dst=DEV)
            / TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(req))
    dev = build_devices(col, None)[0]
    received = [f for f in dev.findings if f["title"] == "Credentials received unencrypted"]
    assert [f["evidence"]["methods"] for f in received] == [["HTTP form credentials"]]
    assert SECRET not in render_html([to_dict(dev)])
