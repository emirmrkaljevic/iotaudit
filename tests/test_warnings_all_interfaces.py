"""Capture warnings appear whichever interface made the report."""

import argparse
from datetime import datetime

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter

from iotaudit import mcp_server
from iotaudit.auto import run_auto
from iotaudit.web import analyze_pcap_file

DEV = "192.0.2.10"
OTHER = "192.0.2.11"
MISSING = "192.0.2.99"


def _packet(src=DEV):
    pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
           / IP(src=src, dst="192.0.2.20") / UDP(sport=50000, dport=8000) / Raw(b"x" * 100))
    return Ether(bytes(pkt))


def _capture(tmp_path, kind):
    path = tmp_path / "capture.pcap"
    writer = PcapWriter(str(path), sync=True)
    if kind != "empty":
        writer.write(_packet())
        writer.write(_packet())
    writer.close()
    if kind == "empty":
        # Some Scapy versions do not create a header until a packet is written.
        path.write_bytes(bytes.fromhex("d4c3b2a1") + (2).to_bytes(2, "little")
                         + (4).to_bytes(2, "little") + bytes(8)
                         + (65535).to_bytes(4, "little") + (1).to_bytes(4, "little"))
    if kind == "cut":
        path.write_bytes(path.read_bytes()[:-20])
    return path


@pytest.fixture
def tools(monkeypatch):
    registered = {}

    class Server:
        def __init__(self, name):
            pass

        def tool(self):
            def register(fn):
                registered[fn.__name__] = fn
                return fn
            return register

    monkeypatch.setattr(mcp_server, "_server_class", lambda: Server)
    mcp_server.create_server()
    return registered


CASES = [
    ("empty", [DEV], "The capture contains no packets"),
    ("complete", [MISSING], f"No IPv4 traffic to or from {MISSING}"),
    ("complete", [DEV, MISSING], f"No IPv4 traffic to or from {MISSING}"),
    ("cut", [DEV], "The last packet in the capture file is incomplete"),
    ("complete", [DEV], None),
]


@pytest.mark.parametrize("kind,selected,expected", CASES)
def test_web_upload_report_shows_capture_warnings(tmp_path, kind, selected, expected):
    path = _capture(tmp_path, kind)
    out = tmp_path / "web.html"
    analyze_pcap_file(path, out, MISSING if selected != [DEV] else DEV)
    html = out.read_text(encoding="utf-8")
    if expected:
        assert "Check the capture." in html
        assert expected in html
    else:
        assert "Check the capture." not in html


@pytest.mark.parametrize("kind,selected,expected", CASES)
def test_mcp_returns_and_renders_capture_warnings(tmp_path, tools, kind, selected, expected):
    path = _capture(tmp_path, kind)
    out = tmp_path / "mcp.html"
    result = tools["analyze_pcap"](str(path), device_ips=selected, report_path=str(out))
    html = out.read_text(encoding="utf-8")
    if expected:
        assert expected in html
        for device in result:
            assert any(expected in w for w in device["capture_warnings"])
    else:
        assert "Check the capture." not in html
        assert all("capture_warnings" not in d for d in result)


def test_mcp_live_capture_returns_warning_for_missing_device(tools, monkeypatch):
    def fake_live(iface, seconds, col):
        col.add(_packet())
        return col

    monkeypatch.setattr(mcp_server, "live", fake_live)
    result = tools["capture"]("example0", seconds=1, device_ips=[DEV, MISSING],
                              i_own_this_network=True)
    assert len(result) == 1
    assert MISSING in result[0]["capture_warnings"][0]


def _auto(tmp_path, kind, devices=(DEV, OTHER)):
    source = _capture(tmp_path, kind)

    def capture(iface, seconds, dest, bpf=None):
        dest.write_bytes(source.read_bytes())
        return seconds

    args = argparse.Namespace(i_own_this_network=True, iface="auto", duration=60,
                              out_dir=str(tmp_path / "audits"))
    rc = run_auto(
        args, consent=lambda _: True, system="Linux", which=lambda name: name, euid=lambda: 0,
        resolve=lambda _: "example0",
        discover=lambda iface: [{"ip": ip, "mac": f"02:00:00:00:00:{i+1:02x}"}
                                for i, ip in enumerate(devices)],
        scan=lambda ip: [], upnp_audit=lambda: {"routers": [], "mappings": [], "errors": []},
        capture=capture, now=datetime(2027, 1, 1, 9, 0, 0),
    )
    assert rc == 0
    return (tmp_path / "audits" / "2027-01-01" / "090000.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("kind,devices,expected", [
    ("empty", (DEV,), "The capture contains no packets"),
    ("complete", (DEV, OTHER), f"No traffic was observed to or from 1 discovered address: {OTHER}"),
    ("cut", (DEV,), "The last packet in the capture file is incomplete"),
    ("complete", (DEV,), None),
])
def test_auto_reports_capture_warnings(tmp_path, capsys, kind, devices, expected):
    html = _auto(tmp_path, kind, devices)
    err = capsys.readouterr().err
    if expected:
        assert expected in html
        assert "warning: " + expected in err
    else:
        assert "Check the capture." not in html
        assert "warning:" not in err
