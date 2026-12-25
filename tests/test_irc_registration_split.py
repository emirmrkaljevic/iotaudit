"""Tests for IRC logins that follow earlier registration lines or carry tags."""

import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_irc_auth

SECRET = "irc-reg-secret-4410"


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=6667, name="irc"):
    pkts = []
    seq = 1000
    for seg in segments:
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
            device = "fd00::50"
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
            device = "192.168.0.50"
        sport, dpt = (54200, dport)
        pkts.append(
            Ether(
                src="02:00:00:00:00:02" if inbound else "02:00:00:00:00:01",
                dst="02:00:00:00:00:01" if inbound else "02:00:00:00:00:02",
            )
            / ip
            / TCP(sport=sport, dport=dpt, seq=seq, flags="PA")
            / Raw(load=seg)
        )
        seq += len(seg)
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.0.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
        device = "192.168.0.50"
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))


def _irc_flagged(dev):
    return any("IRC password" in f["detail"] for f in dev.findings if f["severity"] == "high")


@pytest.mark.parametrize(
    "segments",
    [
        [b"NICK alertbot\r\nPASS ", SECRET.encode() + b"\r\n"],
        [b"NICK alertbot\r\nPA", b"SS " + SECRET.encode() + b"\r\n"],
        [b"CAP LS 302\r\nNICK alertbot\r\nUSER alertbot 0 * :Bot\r\nPASS probe",
         SECRET.encode() + b"\r\n"],
        [b"CAP LS 302\r\nOPER admin", b" " + SECRET.encode() + b"\r\n"],
        [b"NICK alertbot\r\nPRIVMSG NickServ :IDENTIFY", b" " + SECRET.encode() + b"\r\n"],
        [b"PA", b"SS " + SECRET.encode() + b"\r\n"],
        [b"@label=abc PA", b"SS " + SECRET.encode() + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_irc_login_after_registration_lines_split(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _irc_flagged(dev)
    assert SECRET not in raw


def test_irc_login_split_inbound_to_device_server(tmp_path):
    dev, raw = _findings(
        tmp_path, [b"NICK phone\r\nPASS ", SECRET.encode() + b"\r\n"], inbound=True
    )
    assert any("IRC password" in f["detail"] for f in dev.findings)
    assert SECRET not in raw


def test_irc_tags_and_prefix_before_pass():
    assert parse_irc_auth(b"@label=abc PASS " + SECRET.encode() + b"\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b":oldnick PASS " + SECRET.encode() + b"\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"@label=abc PASS :\r\n", 6667) is None
    assert parse_irc_auth(b"@label=abc\r\n", 6667) is None


@pytest.mark.parametrize(
    "segments",
    [
        [b"NICK alertbot\r\nPASS", b" \r\nUSER alertbot 0 * :Bot\r\n"],
        [b"NICK alertbot\r\nUSER alertbot 0 * :Bot\r\nJOIN ", b"#home\r\n"],
        [b"PRIVMSG #home :pass", b"word is not a command\r\n"],
        [b"JOIN #home\r\nPRIVMSG NickServ :HELP", b"\r\n"],
        [b"\x16\x03\x01\x00\x2a\x01\x00\x00", b"\x26\x03\x03PASS " + SECRET.encode()],
    ],
)
def test_irc_split_without_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _irc_flagged(dev)
    assert SECRET not in raw


def test_irc_registration_split_on_other_port_not_flagged(tmp_path):
    dev, _ = _findings(
        tmp_path, [b"NICK alertbot\r\nPASS ", SECRET.encode() + b"\r\n"], dport=7000
    )
    assert not _irc_flagged(dev)
