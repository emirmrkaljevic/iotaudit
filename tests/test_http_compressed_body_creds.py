"""Plaintext HTTP login bodies sent with Content-Encoding gzip or deflate."""

from __future__ import annotations

import gzip
import ipaddress
import zlib

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import HTTP_BODY_MAX, Collector, _decode_content_encoding, parse_http_body_creds
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.40"
SECRET = "compressed-secret-pw"
FORM = b"application/x-www-form-urlencoded"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _raw_deflate(data: bytes) -> bytes:
    co = zlib.compressobj(wbits=-15)
    return co.compress(data) + co.flush()


def _post(body: bytes, encoding: bytes | None, ctype: bytes = FORM, chunked: bool = False) -> bytes:
    head = b"POST /login HTTP/1.1\r\nHost: cam.example\r\nContent-Type: " + ctype + b"\r\n"
    if encoding is not None:
        head += b"Content-Encoding: " + encoding + b"\r\n"
    if chunked:
        chunks = b"".join(b"%x\r\n" % len(body[i:i + 9]) + body[i:i + 9] + b"\r\n"
                          for i in range(0, len(body), 9))
        return head + b"Transfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n"
    return head + b"Content-Length: %d\r\n\r\n" % len(body) + body


def _auth(col: Collector) -> set[str]:
    dev = build_devices(col, None)[0]
    return set().union(*(d.plaintext_auth for d in
                         list(dev.destinations.values()) + list(dev.lan_peers.values())))


def _feed(req: bytes, cuts: list[int] = (), src: str = DEV, dst: str = CLOUD,
          dport: int = 80) -> Collector:
    col = Collector({DEV})
    bounds = [0, *cuts, len(req)]
    for start, end in zip(bounds, bounds[1:], strict=False):
        col.add(Ether() / IP(src=src, dst=dst)
                / TCP(sport=51000, dport=dport, seq=1 + start, flags="PA") / Raw(req[start:end]))
    return col


LOGIN = b"username=admin&password=" + SECRET.encode()


def test_gzip_form_login_is_flagged():
    assert parse_http_body_creds(_post(gzip.compress(LOGIN), b"gzip")) == "HTTP form credentials"


def test_x_gzip_form_login_is_flagged():
    assert parse_http_body_creds(_post(gzip.compress(LOGIN), b"x-gzip")) == "HTTP form credentials"


def test_deflate_form_login_is_flagged_with_zlib_or_raw_stream():
    assert parse_http_body_creds(_post(zlib.compress(LOGIN), b"deflate")) == "HTTP form credentials"
    assert parse_http_body_creds(_post(_raw_deflate(LOGIN), b"Deflate")) == "HTTP form credentials"


def test_gzip_json_and_xml_logins_are_flagged():
    js = b'{"user": "admin", "password": "' + SECRET.encode() + b'"}'
    xml = b"<Login><User>admin</User><Password>" + SECRET.encode() + b"</Password></Login>"
    assert parse_http_body_creds(_post(gzip.compress(js), b"gzip", b"application/json")) \
        == "HTTP JSON credentials"
    assert parse_http_body_creds(_post(gzip.compress(xml), b"gzip", b"application/xml")) \
        == "HTTP XML credentials"


def test_gzip_form_with_empty_password_is_not_flagged():
    assert parse_http_body_creds(_post(gzip.compress(b"username=admin&password="), b"gzip")) is None


def test_chunked_and_gzip_form_login_is_flagged():
    assert parse_http_body_creds(_post(gzip.compress(LOGIN), b"gzip", chunked=True)) \
        == "HTTP form credentials"


def test_cut_off_gzip_body_still_shows_the_password_field():
    body = LOGIN + b"&note=" + b"a" * 300
    packed = gzip.compress(body)
    assert parse_http_body_creds(_post(packed[:40], b"gzip")) == "HTTP form credentials"


def test_invalid_compressed_body_is_not_flagged_and_does_not_raise():
    assert parse_http_body_creds(_post(b"not compressed at all", b"gzip")) is None
    assert parse_http_body_creds(_post(b"\x00\x01", b"deflate")) is None


def test_other_encodings_leave_the_body_alone():
    assert _decode_content_encoding(LOGIN, b"br") == LOGIN
    assert _decode_content_encoding(LOGIN, b"gzip, deflate") == LOGIN
    assert parse_http_body_creds(_post(LOGIN, b"identity")) == "HTTP form credentials"


def test_decompression_is_bounded():
    bomb = gzip.compress(b"a" * (HTTP_BODY_MAX * 200))
    assert len(bomb) < HTTP_BODY_MAX
    assert len(_decode_content_encoding(bomb, b"gzip")) <= HTTP_BODY_MAX


def test_gzip_login_in_capture_one_segment_or_split_is_flagged():
    req = _post(gzip.compress(LOGIN), b"gzip")
    body_at = req.index(b"\r\n\r\n") + 4
    for cuts in ([], [body_at + 5], [body_at + 2, body_at + 11]):
        col = _feed(req, cuts)
        dev = build_devices(col, None)[0]
        assert _auth(col) == {"HTTP form credentials"}, cuts
        html = render_html([to_dict(dev)])
        assert SECRET not in html
        assert "compressed-secret" not in html


def test_gzip_login_sent_to_the_device_is_flagged_as_received():
    req = _post(gzip.compress(b"pwd=" + SECRET.encode()), b"gzip")
    col = _feed(req, src="192.0.2.20", dst=DEV)
    dev = build_devices(col, None)[0]
    received = [f for f in dev.findings if f["title"] == "Credentials received unencrypted"]
    assert received
    assert SECRET not in render_html([to_dict(dev)])
