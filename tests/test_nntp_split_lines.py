"""Tests for NNTP logins split after AUTHINFO USER and two-step SASL PLAIN."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_nntp_auth

SECRET = "nntp-split-secret-5521"
B64 = base64.b64encode(b"\x00nasuser\x00" + SECRET.encode())
EMPTY_B64 = base64.b64encode(b"\x00nasuser\x00")


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=119, name="nntp"):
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



def _nntp_flagged(dev):
    return any("NNTP AUTHINFO" in f["detail"] for f in dev.findings if f["severity"] == "high")


SPLIT_LOGINS = [
    [b"AUTHINFO USER nasuser\r\nAUTHINFO PASS ", SECRET.encode() + b"\r\n"],
    [b"AUTHINFO USER nasuser\r\nAUTHINFO PA", b"SS " + SECRET.encode() + b"\r\n"],
    [b"MODE READER\r\nAUTHI", b"NFO PASS " + SECRET.encode() + b"\r\n"],
    [b"MODE READER\r\nAUTHINFO PASS", b" " + SECRET.encode() + b"\r\n"],
    [b"AUTHINFO SASL PLAIN\r\n", B64 + b"\r\n"],
    [b"AUTHINFO SASL PLAIN\r\n" + B64[:6], B64[6:] + b"\r\n"],
    [b"AUTHINFO SASL PL", b"AIN\r\n" + B64 + b"\r\n"],
    [b"CAPABILITIES\r\nAUTHINFO SASL PLAIN\r\n", B64[:4], B64[4:] + b"\r\n"],
]


@pytest.mark.parametrize("segments", SPLIT_LOGINS)
@pytest.mark.parametrize("v6", [False, True])
def test_nntp_login_split_across_lines_and_segments(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _nntp_flagged(dev)
    assert SECRET not in raw
    assert B64.decode() not in raw


def test_nntp_two_step_sasl_inbound_to_device_server(tmp_path):
    dev, raw = _findings(
        tmp_path, [b"AUTHINFO SASL PLAIN\r\n", B64 + b"\r\n"], inbound=True
    )
    assert any("NNTP AUTHINFO" in f["detail"] for f in dev.findings)
    assert SECRET not in raw and B64.decode() not in raw


def test_parse_nntp_two_step_sasl_plain():
    assert parse_nntp_auth(b"AUTHINFO SASL PLAIN\r\n" + B64 + b"\r\n", 119) == "NNTP AUTHINFO"
    assert parse_nntp_auth(b"authinfo sasl plain\r\n" + B64 + b"\r\n", 119) == "NNTP AUTHINFO"
    assert parse_nntp_auth(b"AUTHINFO SASL PLAIN\r\n" + B64 + b"\r\n", 563) is None
    # The response line must be complete before it is judged.
    assert parse_nntp_auth(b"AUTHINFO SASL PLAIN\r\n" + B64, 119) is None


@pytest.mark.parametrize(
    "segments",
    [
        [b"AUTHINFO SASL PLAIN\r\n", EMPTY_B64 + b"\r\n"],
        [b"AUTHINFO SASL PLAIN\r\n", b"*\r\n"],
        [b"AUTHINFO SASL SCRAM-SHA-1\r\n", B64 + b"\r\n"],
        [b"AUTHINFO USER nasuser\r\nGROUP", b" comp.lang.python\r\n"],
        [b"AUTHINFO USER nasuser\r\nAUTHINFO PASS", b" \r\n"],
        [b"AUTHINFO SASL PLAIN\r\n", B64],
    ],
)
def test_nntp_split_without_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _nntp_flagged(dev)
    assert SECRET not in raw


def test_nntp_two_step_on_other_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"AUTHINFO SASL PLAIN\r\n", B64 + b"\r\n"], dport=563)
    assert not _nntp_flagged(dev)
