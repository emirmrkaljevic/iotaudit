"""Tests for IMAP LOGIN commands that send the user name or password as a literal."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_imap_auth

SECRET = "imap-literal-secret-4417"
S = SECRET.encode()
PW_LITERAL = b"{%d}\r\n" % len(S)
N = b"%d" % len(S)


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=143, name="imaplit", gap=False):
    pkts = []
    seq = 1000
    for i, seg in enumerate(segments):
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
        sport, dpt = 54200, dport
        if gap and i == len(segments) - 1:
            seq += 7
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
    device = "192.168.0.50"
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.0.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))


def _imap_flagged(dev):
    return any("IMAP LOGIN" in f["detail"] for f in dev.findings)


def _assert_no_secret(raw):
    assert SECRET not in raw
    assert base64.b64encode(S).decode() not in raw


@pytest.mark.parametrize(
    "segments",
    [
        # Synchronizing literals: the user name and the password each follow their marker line.
        [b"a1 LOGIN {6}\r\n", b"alerts " + PW_LITERAL, S + b"\r\n"],
        # Non-synchronizing literals (LITERAL+) in one write.
        [b"a1 LOGIN {6+}\r\nalerts {" + N + b"+}\r\n" + S + b"\r\n"],
        # Only the user name is a literal; the password is on the next line.
        [b"a1 LOGIN {6}\r\n", b"alerts " + S + b"\r\n"],
        # Quoted user name with a literal password split inside the password octets.
        [b'a0 CAPABILITY\r\na1 LOGIN "alerts" ' + PW_LITERAL + S[:5], S[5:] + b"\r\n"],
        # Literal marker itself split across segments.
        [b"a1 LOGIN {6}\r\nalerts {" + N[:1], N[1:] + b"}\r\n" + S + b"\r\n"],
        # BINARY literal (LITERAL-) marker for the user name.
        [b"a1 LOGIN ~{6}\r\n", b"alerts " + S + b"\r\n"],
        # Literal user name containing a CRLF, followed by the password.
        [b"a1 LOGIN {8}\r\n", b"ale\r\nrts " + S + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_imap_literal_login_detected(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _imap_flagged(dev)
    _assert_no_secret(raw)


def test_imap_literal_login_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"a1 LOGIN {5}\r\n", b"phone " + S + b"\r\n"], inbound=True)
    assert _imap_flagged(dev)
    _assert_no_secret(raw)


def test_imap_literal_login_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"a1 LOGIN {6}\r\n", b"alerts " + S + b"\r\n"], gap=True)
    assert not _imap_flagged(dev)
    _assert_no_secret(raw)


@pytest.mark.parametrize(
    "segments",
    [
        [b'a1 LOGIN alerts ""\r\n'],
        [b"a1 LOGIN alerts {0}\r\n", b"\r\n"],
        [b"a1 LOGIN {6}\r\n", b'alerts ""\r\n'],
        [b"a1 LOGIN {6}\r\n", b"alerts {0+}\r\n\r\n"],
        [b"a1 LOGIN alerts\r\n"],
        [b"a1 LOGIN {6}\r\n", b"alerts\r\n"],
    ],
)
def test_imap_login_without_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _imap_flagged(dev)
    _assert_no_secret(raw)


def test_imap_literal_login_on_imaps_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"a1 LOGIN {6}\r\n", b"alerts " + S + b"\r\n"], dport=993)
    assert not _imap_flagged(dev)


def test_imap_append_literal_containing_login_text_not_flagged(tmp_path):
    body = b"a1 LOGIN alerts " + S + b"\r\n"
    msg = b"x1 APPEND saved {%d}\r\n" % len(body) + body + b"\r\n"
    dev, raw = _findings(tmp_path, [msg[:12], msg[12:]])
    assert not _imap_flagged(dev)
    _assert_no_secret(raw)


def test_parse_imap_auth_literals_unit():
    assert parse_imap_auth(b"a1 LOGIN {6}\r\nalerts " + S + b"\r\n", 143) == "IMAP LOGIN"
    assert parse_imap_auth(b'a1 LOGIN "al erts" "' + S + b'"\r\n', 143) == "IMAP LOGIN"
    assert parse_imap_auth(b'a1 LOGIN alerts ""\r\n', 143) is None
    assert parse_imap_auth(b"a1 LOGIN alerts " + S + b"\r\n", 143) == "IMAP LOGIN"
    assert parse_imap_auth(b"a2 AUTHENTICATE PLAIN\r\n", 143) == "IMAP AUTHENTICATE PLAIN"
