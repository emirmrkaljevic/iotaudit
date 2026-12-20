"""Credentials a phone or PC sends in the clear to the device's own services."""

from __future__ import annotations

import base64
import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector
from iotaudit.diff import audit_from_devices, diff_audits
from iotaudit.report import render_html

DEV = "192.168.1.50"
DEV_MAC = "02:00:00:00:00:50"
PHONE = "192.168.1.20"
PHONE_MAC = "02:00:00:00:00:20"
SECRET = "phone-login-secret"


@pytest.fixture(autouse=True)
def _test_net_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _basic(secret: str = SECRET) -> bytes:
    token = base64.b64encode(f"admin:{secret}".encode()).decode()
    return (f"GET /cgi-bin/snapshot.cgi HTTP/1.1\r\nHost: device.example\r\n"
            f"Authorization: Basic {token}\r\n\r\n").encode()


def _to_device(payload: bytes, *, seq: int = 1, sport: int = 51000, dport: int = 80,
               src: str = PHONE) -> Ether:
    return (Ether(src=PHONE_MAC) / IP(src=src, dst=DEV)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _received(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials received unencrypted"]


def _sent(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_http_basic_login_to_device_web_page_is_flagged_as_received():
    col = Collector({DEV})
    col.add(_to_device(_basic()))
    dev = build_devices(col, None)[0]
    assert dev.ip == DEV
    found = _received(dev)
    assert len(found) == 1
    assert found[0]["severity"] == "high"
    assert found[0]["evidence"] == {"methods": ["HTTP Basic"], "direction": "to_device", "lan": True}
    assert "sent HTTP Basic credentials without encryption to the device" in found[0]["detail"]
    # It is not reported as something the device itself sent.
    assert _sent(dev) == []
    html = render_html([to_dict(dev)])
    assert SECRET not in html and base64.b64encode(f"admin:{SECRET}".encode()).decode() not in html


def test_split_login_to_device_is_joined():
    req = _basic()
    half = len(req) // 2
    col = Collector({DEV})
    col.add(_to_device(req[:half], seq=1))
    col.add(_to_device(req[half:], seq=1 + half))
    dev = build_devices(col, None)[0]
    assert [x["evidence"]["methods"] for x in _received(dev)] == [["HTTP Basic"]]


def test_login_form_body_split_from_headers_is_flagged():
    body = b"username=admin&password=zzz"
    head = (b"POST /login HTTP/1.1\r\nHost: device.example\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n")
    col = Collector({DEV})
    col.add(_to_device(head, seq=1))
    col.add(_to_device(body, seq=1 + len(head)))
    dev = build_devices(col, None)[0]
    found = _received(dev)
    assert [x["evidence"]["methods"] for x in found] == [["HTTP form credentials"]]
    assert "sent HTTP form credentials without encryption" in found[0]["detail"]
    assert "zzz" not in render_html([to_dict(dev)])


def test_ftp_login_to_device_ftp_server_is_flagged():
    col = Collector({DEV})
    col.add(_to_device(b"USER admin\r\n", dport=21, seq=1))
    col.add(_to_device(b"PASS ftppw123\r\n", dport=21, seq=14))
    dev = build_devices(col, None)[0]
    assert [x["evidence"]["methods"] for x in _received(dev)] == [["FTP password"]]
    assert "ftppw123" not in render_html([to_dict(dev)])


def test_ipv6_login_to_device_is_flagged_as_received():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.1")
            / TCP(sport=40000, dport=80, seq=1, flags="S"))
    col.add(Ether(src=DEV_MAC) / IPv6(src="fe80::50", dst="fe80::99")
            / TCP(sport=40001, dport=443, seq=1, flags="S"))
    col.add(Ether(src=PHONE_MAC) / IPv6(src="fe80::20", dst="fe80::50")
            / TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(_basic()))
    dev = build_devices(col, None)[0]
    assert [x["evidence"]["methods"] for x in _received(dev)] == [["HTTP Basic"]]
    assert _sent(dev) == []


def test_login_from_internet_peer_is_flagged_without_lan_note():
    col = Collector({DEV})
    col.add(_to_device(_basic(), src="203.0.113.7"))
    dev = build_devices(col, None)[0]
    found = _received(dev)
    assert len(found) == 1
    assert found[0]["evidence"] == {"methods": ["HTTP Basic"], "direction": "to_device"}
    assert "local network" not in found[0]["detail"]


def test_device_response_is_not_flagged_as_received():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst=PHONE)
            / TCP(sport=80, dport=51000, seq=1, flags="PA")
            / Raw(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"cam\"\r\n\r\n"))
    col.add(_to_device(b"GET / HTTP/1.1\r\nHost: device.example\r\n\r\n"))
    dev = build_devices(col, None)[0]
    assert _received(dev) == []


def test_device_sending_credentials_is_still_reported_as_sent():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.10")
            / TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(_basic()))
    dev = build_devices(col, None)[0]
    assert len(_sent(dev)) == 1
    assert _received(dev) == []


def test_diff_reports_new_received_credentials():
    before = Collector({DEV})
    before.add(_to_device(b"GET / HTTP/1.1\r\nHost: device.example\r\n\r\n"))
    after = Collector({DEV})
    after.add(_to_device(_basic()))
    old = [to_dict(d) for d in build_devices(before, None)]
    new = [to_dict(d) for d in build_devices(after, None)]
    result = diff_audits(audit_from_devices(old), audit_from_devices(new))
    text = str(result)
    assert "HTTP Basic" in text
    assert SECRET not in text
