"""Bare 'token' fields and hyphenated or percent-encoded credential field names."""

from __future__ import annotations

import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_http_auth_scheme, parse_http_body_creds

SECRET = "field-name-secret-9041"


def _get(target: bytes, version: bytes = b"HTTP/1.1") -> bytes:
    return b"GET " + target + b" " + version + b"\r\nHost: cam.example.com\r\n\r\n"


def _post(body: bytes, ctype: bytes) -> bytes:
    return (b"POST /login HTTP/1.1\r\nHost: cam.example.com\r\nContent-Type: " + ctype
            + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


@pytest.mark.parametrize("target", [
    b"/stream?token=" + SECRET.encode(),
    b"/stream?TOKEN=" + SECRET.encode(),
    b"/stream?api-key=" + SECRET.encode(),
    b"/stream?access-token=" + SECRET.encode(),
    b"/stream?auth-token=" + SECRET.encode(),
    b"/stream?pass%77ord=" + SECRET.encode(),
    b"/stream?channel=1&Token=" + SECRET.encode(),
])
def test_query_token_and_hyphenated_names(target):
    assert parse_http_auth_scheme(_get(target)) == "HTTP query credentials"


def test_rtsp_query_token():
    req = b"DESCRIBE rtsp://cam.example.com/live?token=" + SECRET.encode() + b" RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    assert parse_http_auth_scheme(req) == "RTSP query credentials"


@pytest.mark.parametrize("target", [
    b"/stream?token=",
    b"/stream?token_type=bearer",
    b"/stream?csrftoken=abc",
    b"/stream?api-key=",
    b"/stream?page=token",
])
def test_query_names_that_are_not_secrets(target):
    assert parse_http_auth_scheme(_get(target)) is None


def test_body_token_and_hyphenated_names():
    form = b"application/x-www-form-urlencoded"
    assert parse_http_body_creds(_post(b"user=a&token=" + SECRET.encode(), form)) == "HTTP form credentials"
    assert parse_http_body_creds(_post(b"user=a&api-key=" + SECRET.encode(), form)) == "HTTP form credentials"
    assert parse_http_body_creds(_post(b'{"user":"a","token":"' + SECRET.encode() + b'"}',
                                       b"application/json")) == "HTTP JSON credentials"
    assert parse_http_body_creds(_post(b'{"a":{"Access-Token":"' + SECRET.encode() + b'"}}',
                                       b"application/json")) == "HTTP JSON credentials"
    assert parse_http_body_creds(_post(b"<login><Token>" + SECRET.encode() + b"</Token></login>",
                                       b"application/xml")) == "HTTP XML credentials"
    mp = (b"--xyz\r\nContent-Disposition: form-data; name=\"api-key\"\r\n\r\n" + SECRET.encode()
          + b"\r\n--xyz--\r\n")
    assert parse_http_body_creds(_post(mp, b"multipart/form-data; boundary=xyz")) == "HTTP form credentials"


def test_body_empty_token_ignored():
    form = b"application/x-www-form-urlencoded"
    assert parse_http_body_creds(_post(b"user=a&token=", form)) is None
    assert parse_http_body_creds(_post(b'{"user":"a","token":""}', b"application/json")) is None


def _flow(parts: list[bytes], *, sport: int, v6: bool = False, src=None, dst=None) -> list:
    pkts = []
    seq = 4000
    for part in parts:
        eth = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        ip = IPv6(src="2001:db8::10", dst="2001:db8::30") if v6 else IP(
            src=src or "192.0.2.10", dst=dst or "198.51.100.30")
        pkts.append(eth / ip / TCP(sport=sport, dport=80, flags="PA", seq=seq) / Raw(load=part))
        seq += len(part)
    return pkts


def _kinds(tmp_path, pkts, focus=None):
    pcap = tmp_path / "field_names.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == "192.0.2.10")
    sent, received = set(), set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        sent |= dd.plaintext_auth
        received |= dd.plaintext_auth_in
    return dev, sent, received, json.dumps(to_dict(dev))


def test_query_token_pcap_ipv4_ipv6_split_and_no_secret(tmp_path):
    req = _get(b"/snapshot.jpg?api-key=" + SECRET.encode())
    pkts = _flow([req[:20], req[20:]], sport=51200)
    pkts += _flow([_get(b"/live?token=" + SECRET.encode())], sport=51201, v6=True)
    dev, sent, _received, raw = _kinds(tmp_path, pkts)
    assert "HTTP query credentials" in sent
    assert SECRET not in raw
    assert any("HTTP query credentials" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_form_token_sent_to_device(tmp_path):
    body = b"user=admin&token=" + SECRET.encode()
    pkts = _flow([_post(body, b"application/x-www-form-urlencoded")], sport=51202,
                 src="192.0.2.77", dst="192.0.2.10")
    dev, _sent, received, raw = _kinds(tmp_path, pkts, focus={"192.0.2.10"})
    assert "HTTP form credentials" in received
    assert SECRET not in raw
    assert any(f["title"] == "Credentials received unencrypted" for f in dev.findings)
