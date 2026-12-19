"""Plaintext RTSP logins and passwords written into the request URL."""

from __future__ import annotations

import base64
import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_http_auth_scheme
from iotaudit.report import render_html

DEV = "192.0.2.10"
CAM = "203.0.113.20"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = CAM, dport: int = 554,
          sport: int = 51000, seq: int = 1) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_rtsp_auth_scheme_labels():
    basic = b"DESCRIBE rtsp://cam.example/live RTSP/1.0\r\nCSeq: 2\r\nAuthorization: Basic YWRtaW46cHc=\r\n\r\n"
    assert parse_http_auth_scheme(basic) == "RTSP Basic"
    digest = b"SETUP rtsp://cam.example/live/track1 RTSP/1.0\r\nAuthorization: Digest username=\"a\"\r\n\r\n"
    assert parse_http_auth_scheme(digest) == "RTSP Digest"
    assert parse_http_auth_scheme(b"DESCRIBE rtsp://cam.example/live RTSP/1.0\r\nCSeq: 2\r\n\r\n") is None
    # HTTP labels are unchanged
    assert parse_http_auth_scheme(b"GET / HTTP/1.1\r\nAuthorization: Basic eA==\r\n\r\n") == "HTTP Basic"


def test_url_credentials_in_request_line():
    assert parse_http_auth_scheme(
        b"DESCRIBE rtsp://admin:campass@cam.example:554/live RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    ) == "RTSP URL credentials"
    assert parse_http_auth_scheme(
        b"GET http://admin:proxypass@proxy.example/snap HTTP/1.1\r\nHost: proxy.example\r\n\r\n"
    ) == "HTTP URL credentials"
    # A user name without a password, an @ in the path, or a plain path is not a credential.
    assert parse_http_auth_scheme(b"DESCRIBE rtsp://admin@cam.example/live RTSP/1.0\r\n\r\n") is None
    assert parse_http_auth_scheme(b"GET /users/a:b@c HTTP/1.1\r\nHost: cam.example\r\n\r\n") is None
    assert parse_http_auth_scheme(b"GET http://cam.example/snap HTTP/1.1\r\n\r\n") is None
    # Header scheme wins when both are present.
    both = b"DESCRIBE rtsp://admin:campass@cam.example/live RTSP/1.0\r\nAuthorization: Basic eA==\r\n\r\n"
    assert parse_http_auth_scheme(both) == "RTSP Basic"


def test_rtsp_basic_login_to_internet_camera_is_flagged_without_secret():
    secret = "rtsp-camera-secret"
    token = base64.b64encode(f"admin:{secret}".encode()).decode()
    req = (f"DESCRIBE rtsp://cam.example/live RTSP/1.0\r\nCSeq: 2\r\n"
           f"Authorization: Basic {token}\r\n\r\n").encode()
    col = Collector({DEV})
    _send(col, req)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "RTSP Basic" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert secret not in html and token not in html


def test_rtsp_request_split_over_segments_is_flagged():
    req = (b"SETUP rtsp://cam.example/live/track1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast\r\n"
           b"Authorization: Digest username=\"admin\", response=\"abc\"\r\n\r\n")
    col = Collector({DEV})
    _send(col, req[:40], seq=500)
    _send(col, req[40:], seq=540)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "RTSP Digest" in creds[0]["detail"]


def test_rtsp_url_password_to_lan_recorder_is_flagged_without_secret():
    req = b"DESCRIBE rtsp://admin:recorder-secret@192.168.1.30:554/live RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    col = Collector({DEV})
    _send(col, req, dst="192.168.1.30")
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "RTSP URL credentials" in creds[0]["detail"]
    assert "recorder-secret" not in render_html([to_dict(dev)])


def test_rtsp_without_login_is_not_flagged():
    col = Collector({DEV})
    _send(col, b"OPTIONS rtsp://cam.example/live RTSP/1.0\r\nCSeq: 1\r\n\r\n")
    _send(col, b"PLAY rtsp://cam.example/live RTSP/1.0\r\nCSeq: 4\r\nSession: 1\r\n\r\n", seq=200)
    dev = build_devices(col, None)[0]
    assert _creds(dev) == []
def test_query_string_credentials_in_http_and_rtsp():
    assert parse_http_auth_scheme(
        b"GET /cgi-bin/snapshot.cgi?user=admin&pwd=camsecret HTTP/1.1\r\nHost: cam.example\r\n\r\n"
    ) == "HTTP query credentials"
    assert parse_http_auth_scheme(
        b"DESCRIBE rtsp://cam.example/stream?password=camsecret RTSP/2.0\r\nCSeq: 1\r\n\r\n"
    ) == "RTSP query credentials"
    assert parse_http_auth_scheme(
        b"GET /api/status?api_key=tok123 HTTP/1.1\r\nHost: api.example\r\n\r\n"
    ) == "HTTP query credentials"
    # Empty value or unrelated query param is not flagged.
    assert parse_http_auth_scheme(
        b"GET /cgi-bin/snapshot.cgi?user=admin&pwd= HTTP/1.1\r\nHost: cam.example\r\n\r\n"
    ) is None
    assert parse_http_auth_scheme(
        b"GET /api/status?channel=1&quality=high HTTP/1.1\r\nHost: cam.example\r\n\r\n"
    ) is None


def test_http_query_password_is_flagged_without_storing_secret():
    secret = "snapshot-query-secret-99"
    req = f"GET /cgi-bin/snapshot.cgi?user=admin&pwd={secret} HTTP/1.1\r\nHost: cam.example\r\n\r\n".encode()
    col = Collector({DEV})
    _send(col, req, dport=80)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP query credentials" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert secret not in html
