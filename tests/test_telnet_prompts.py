"""Telnet login and password prompts from the device's own Telnet server."""

from __future__ import annotations

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_telnet_prompt, strip_telnet_commands
from iotaudit.report import render_html

DEV = "192.168.1.50"
DEV_MAC = "02:00:00:00:00:50"
CLIENT = "192.168.1.20"
TITLE = "Telnet login offered without encryption"


def _server_sends(col: Collector, payload: bytes, seq: int, *, sport: int = 23, dport: int = 53000) -> None:
    col.add(Ether(src=DEV_MAC, dst="02:00:00:00:00:20") / IP(src=DEV, dst=CLIENT)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _client_sends(col: Collector, payload: bytes, seq: int, *, dport: int = 23, sport: int = 53000) -> None:
    col.add(Ether(src="02:00:00:00:00:20", dst=DEV_MAC) / IP(src=CLIENT, dst=DEV)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _telnet(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == TITLE]


def test_strip_and_prompt_unit():
    assert strip_telnet_commands(b"\xff\xfb\x01\xff\xfd\x1fLogin: ") == b"Login: "
    assert strip_telnet_commands(b"a\xff\xfab\x01\x02\xff\xf0b") == b"ab"
    assert strip_telnet_commands(b"\xff\xff") == b"\xff"
    assert parse_telnet_prompt(b"\r\nPassword: ") == "Telnet password"
    assert parse_telnet_prompt(b"camera login: ") == "Telnet login"
    assert parse_telnet_prompt(b"Welcome to the camera\r\n# ") is None


def test_password_prompt_split_across_segments_is_flagged():
    col = Collector({DEV})
    _server_sends(col, b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18", 1)
    _server_sends(col, b"\r\nLogin: ", 10)
    _client_sends(col, b"admin\r\n", 1)
    _server_sends(col, b"\r\nPass", 19)
    _server_sends(col, b"word: ", 25)
    typed = b"telnet-typed-secret-17\r\n"
    _client_sends(col, typed, 8)
    dev = build_devices(col, None)[0]
    found = _telnet(dev)
    assert len(found) == 1
    assert found[0]["severity"] == "high"
    assert found[0]["evidence"]["methods"] == ["Telnet login", "Telnet password"]
    assert "username and a password" in found[0]["detail"]
    assert not [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert "telnet-typed-secret-17" not in render_html([to_dict(dev)])


def test_login_prompt_only_is_flagged_on_alternate_port():
    col = Collector({DEV})
    _server_sends(col, b"\r\nUsername: ", 1, sport=2323)
    dev = build_devices(col, None)[0]
    found = _telnet(dev)
    assert len(found) == 1
    assert found[0]["evidence"]["methods"] == ["Telnet login"]


def test_telnet_output_without_prompt_is_not_flagged():
    col = Collector({DEV})
    _server_sends(col, b"\xff\xfb\x01\xff\xfb\x03", 1)
    _server_sends(col, b"BusyBox v1.19.4\r\n# ", 7)
    dev = build_devices(col, None)[0]
    assert _telnet(dev) == []


def test_prompt_from_a_telnet_server_the_device_connects_to_is_not_its_own():
    # The device is the Telnet client here; the prompt comes from the peer.
    col = Collector({DEV})
    col.add(Ether(src="02:00:00:00:00:20", dst=DEV_MAC) / IP(src=CLIENT, dst=DEV)
            / TCP(sport=23, dport=53000, seq=1, flags="PA") / Raw(b"\r\nlogin: "))
    for dev in build_devices(col, None):
        if dev.ip == DEV:
            assert _telnet(dev) == []


def test_ipv6_telnet_prompt_is_flagged():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.1")
            / TCP(sport=40000, dport=80, seq=1, flags="S"))
    col.add(Ether(src=DEV_MAC) / IPv6(src="fe80::50", dst="fe80::20")
            / TCP(sport=23, dport=53000, seq=1, flags="PA") / Raw(b"\r\nlogin: "))
    col.add(Ether(src=DEV_MAC) / IPv6(src="fe80::50", dst="fe80::20")
            / TCP(sport=23, dport=53000, seq=10, flags="PA") / Raw(b"\r\nPassword: "))
    devs = [d for d in build_devices(col, None) if d.ip == DEV]
    found = [x for d in devs for x in _telnet(d)]
    assert len(found) == 1
    assert "Telnet password" in found[0]["evidence"]["methods"]
