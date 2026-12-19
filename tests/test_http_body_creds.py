"""Passwords and tokens in plaintext HTTP POST/PUT/PATCH bodies."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_http_body_creds
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.40"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = CLOUD, dport: int = 80,
          sport: int = 52000, seq: int = 1) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def _post(body: bytes, ctype: bytes, extra: bytes = b"") -> bytes:
    return (b"POST /login HTTP/1.1\r\nHost: cloud.example.com\r\nContent-Type: " + ctype
            + b"\r\nContent-Length: " + str(len(body)).encode() + extra + b"\r\n\r\n" + body)


FORM = b"application/x-www-form-urlencoded"


def test_parse_http_body_creds_unit():
    assert parse_http_body_creds(_post(b"user=a&password=x1", FORM)) == "HTTP form credentials"
    assert parse_http_body_creds(_post(b"user=a&Pass%77ord=x1", FORM)) == "HTTP form credentials"
    assert parse_http_body_creds(_post(b"user=a&password=", FORM)) is None
    assert parse_http_body_creds(_post(b"user=a&password_hint=x1", FORM)) is None
    assert parse_http_body_creds(_post(b'{"user":"a","auth":{"pwd":"x1"}}', b"application/json")) \
        == "HTTP JSON credentials"
    assert parse_http_body_creds(_post(b'{"user":"a","password":""}', b"application/json")) is None
    assert parse_http_body_creds(_post(b'{"user":"a","api_key":"k1"', b"application/json")) \
        == "HTTP JSON credentials"
    multi = (b"--zz\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\na\r\n"
             b"--zz\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx1\r\n--zz--\r\n")
    assert parse_http_body_creds(_post(multi, b"multipart/form-data; boundary=zz")) == "HTTP form credentials"
    assert parse_http_body_creds(b"GET /login HTTP/1.1\r\n\r\npassword=x1") is None
    # Headers not finished yet: no body to judge.
    assert parse_http_body_creds(b"POST /login HTTP/1.1\r\nContent-Type: application/json\r\n") is None


def test_form_login_to_cloud_over_http_is_flagged_without_secret():
    secret = "cloud-form-secret-31"
    col = Collector({DEV})
    _send(col, _post(f"username=cam&password={secret}".encode(), FORM))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "HTTP form credentials" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_json_password_to_lan_recorder_is_flagged_without_secret():
    secret = "nvr-json-secret-52"
    col = Collector({DEV})
    _send(col, _post(f'{{"user":"admin","password":"{secret}"}}'.encode(), b"application/json"),
          dst="192.168.1.60", dport=8080)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP JSON credentials" in creds[0]["detail"] and "local network" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_body_in_the_segment_after_the_headers_is_flagged():
    secret = "split-body-secret-63"
    body = f"username=cam&password={secret}".encode()
    full = _post(body, FORM)
    head = full[:len(full) - len(body)]
    col = Collector({DEV})
    _send(col, head, seq=1)
    _send(col, body[:10], seq=1 + len(head))
    _send(col, body[10:], seq=1 + len(head) + 10)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP form credentials" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])
    assert col._http_body_pending == {}


def test_headers_split_and_body_in_later_segment_is_flagged():
    secret = "split-head-secret-74"
    body = f'{{"password":"{secret}"}}'.encode()
    full = _post(body, b"application/json")
    head = full[:len(full) - len(body)]
    col = Collector({DEV})
    _send(col, head[:30], seq=1)
    _send(col, head[30:], seq=31)
    _send(col, body, seq=1 + len(head))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP JSON credentials" in creds[0]["detail"]


def test_chunked_form_body_in_later_segment_is_flagged():
    secret = "chunked-secret-85"
    body = f"username=cam&password={secret}".encode()
    chunk = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    head = (b"POST /login HTTP/1.1\r\nHost: cloud.example.com\r\nContent-Type: " + FORM
            + b"\r\nTransfer-Encoding: chunked\r\n\r\n")
    col = Collector({DEV})
    _send(col, head, seq=1)
    _send(col, chunk, seq=1 + len(head))
    dev = build_devices(col, None)[0]
    assert len(_creds(dev)) == 1


def test_ipv6_form_login_is_flagged():
    secret = "v6-form-secret-96"
    col = Collector({DEV})
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst="192.168.1.1")
            / TCP(sport=40000, dport=80, seq=1, flags="S"))
    col.add(Ether(src="02:00:00:00:00:10") / IPv6(src="2001:db8::10", dst="2001:db8:1::40")
            / TCP(sport=52000, dport=80, seq=1, flags="PA")
            / Raw(_post(f"password={secret}".encode(), FORM)))
    devs = [d for d in build_devices(col, None) if d.ip == DEV]
    creds = [c for d in devs for c in _creds(d)]
    assert len(creds) == 1
    assert secret not in render_html([to_dict(d) for d in devs])


def test_post_without_password_fields_is_not_flagged():
    col = Collector({DEV})
    _send(col, _post(b"event=motion&zone=1", FORM))
    _send(col, _post(b'{"event":"motion","password_required":true}', b"application/json"), sport=52001)
    dev = build_devices(col, None)[0]
    assert _creds(dev) == []
