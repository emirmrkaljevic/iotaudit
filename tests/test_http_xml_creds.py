"""Plaintext XML and SOAP/ONVIF credentials in HTTP POST/PUT/PATCH bodies."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_http_body_creds
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.42"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = CLOUD, dport: int = 80,
          sport: int = 52300, seq: int = 1) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def _post_xml(body: bytes, ctype: bytes = b"application/soap+xml; charset=utf-8") -> bytes:
    return (b"POST /onvif/device_service HTTP/1.1\r\nHost: cam.local\r\n"
            b"Content-Type: " + ctype + b"\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)


def test_parse_xml_and_soap_creds_unit():
    soap_plain = (
        b'<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        b'<s:Header><wsse:Security><wsse:UsernameToken>'
        b'<wsse:Username>admin</wsse:Username>'
        b'<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/'
        b'oasis-200401-wss-username-token-profile-1.0#PasswordText">cam-pass</wsse:Password>'
        b'</wsse:UsernameToken></wsse:Security></s:Header></s:Envelope>'
    )
    assert parse_http_body_creds(_post_xml(soap_plain)) == "HTTP XML credentials"

    # Default WS-Security Password without Type attribute is PasswordText (cleartext).
    soap_default = b"<Envelope><wsse:Password>cam-pass</wsse:Password></Envelope>"
    assert parse_http_body_creds(_post_xml(soap_default)) == "HTTP XML credentials"

    # WS-Security PasswordDigest is a digest, not a plaintext password.
    soap_digest = (
        b'<s:Envelope><wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/'
        b'oasis-200401-wss-username-token-profile-1.0#PasswordDigest">AbCdEf==</wsse:Password>'
        b'</s:Envelope>'
    )
    assert parse_http_body_creds(_post_xml(soap_digest)) is None

    # Generic camera CGI XML payload.
    cgi_xml = b"<Login><User>admin</User><Password>s3cr3t</Password></Login>"
    assert parse_http_body_creds(_post_xml(cgi_xml, b"application/xml")) == "HTTP XML credentials"

    # Empty password tag is ignored.
    assert parse_http_body_creds(_post_xml(b"<Login><Password>   </Password></Login>", b"text/xml")) is None


def test_soap_plaintext_password_to_lan_peer_is_flagged_without_secret():
    secret = "onvif-cleartext-secret-99"
    col = Collector({DEV})
    body = (
        f'<s:Envelope><s:Header><wsse:Security><wsse:UsernameToken>'
        f'<wsse:Username>admin</wsse:Username>'
        f'<wsse:Password>{secret}</wsse:Password>'
        f'</wsse:UsernameToken></wsse:Security></s:Header></s:Envelope>'
    ).encode()
    _send(col, _post_xml(body), dst="192.168.1.70", dport=8000)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "HTTP XML credentials" in creds[0]["detail"]
    assert "local network" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_split_xml_body_is_flagged():
    secret = "xml-split-secret-44"
    col = Collector({DEV})
    body = f"<Config><api_key>{secret}</api_key></Config>".encode()
    full = _post_xml(body, b"text/xml")
    split = full.index(b"\r\n\r\n") + 4
    _send(col, full[:split], seq=1)
    _send(col, full[split:], seq=1 + split)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP XML credentials" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])
