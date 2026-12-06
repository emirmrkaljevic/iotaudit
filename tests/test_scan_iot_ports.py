"""The default port scan also checks risky IoT ports outside nmap's top 200."""

import subprocess

from iotaudit import scan
from iotaudit.grading import safety_verdict, summarize
from iotaudit.models import Device


def _xml(*ports):
    rows = "".join(
        f'<port protocol="tcp" portid="{num}"><state state="open"/>'
        f'<service name="{name}"/></port>'
        for num, name in ports
    )
    return f'<?xml version="1.0"?><nmaprun><host><ports>{rows}</ports></host></nmaprun>'


class _Runner:
    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = []

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        out = self.outputs.pop(0)
        if isinstance(out, BaseException):
            raise out
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")


def _patch(monkeypatch, runner):
    monkeypatch.setattr(scan.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(scan.subprocess, "run", runner)


def test_iot_ports_not_in_top_200_are_scanned_and_rated(monkeypatch):
    runner = _Runner([
        _xml((80, "http"), (23, "telnet")),
        _xml((23, "telnet"), (1883, "mqtt"), (8899, "onvif"), (2323, "telnet")),
    ])
    _patch(monkeypatch, runner)
    ports = scan.nmap_scan("192.168.0.50")
    assert len(runner.calls) == 2
    assert "--top-ports" in runner.calls[0]
    extra = runner.calls[1][runner.calls[1].index("-p") + 1].split(",")
    for port in ("1883", "2323", "6668", "7547", "8899", "34567", "37777"):
        assert port in extra
    by_port = {p["port"]: p for p in ports}
    assert sorted(by_port) == [23, 80, 1883, 2323, 8899]
    assert [p["port"] for p in ports] == [23, 80, 1883, 2323, 8899]
    assert by_port[2323]["risk"] == "high"
    assert by_port[1883]["risk"] == "medium"
    assert sum(1 for p in ports if p["port"] == 23) == 1


def test_failed_second_pass_keeps_the_main_scan(monkeypatch):
    runner = _Runner([
        _xml((23, "telnet")),
        subprocess.TimeoutExpired(["nmap"], 300),
    ])
    _patch(monkeypatch, runner)
    ports = scan.nmap_scan("192.168.0.50")
    assert [p["port"] for p in ports] == [23]


def test_udp_scan_has_no_tcp_second_pass(monkeypatch):
    runner = _Runner([_xml()])
    _patch(monkeypatch, runner)
    assert scan.nmap_scan("192.168.0.50", udp=True) == []
    assert len(runner.calls) == 1


def test_new_risky_ports_get_short_labels_in_verdict_and_summary():
    dev = Device(ip="192.168.0.50")
    dev.open_ports = scan.parse_nmap_xml(_xml((2323, "telnet"), (1883, "mqtt"), (7547, "cwmp")))
    dev.grade, dev.score = "D", 50
    verdict = safety_verdict(dev)
    assert "Telnet, MQTT, and TR-069 open on the LAN" in verdict
    assert "Telnet (port 2323) is open on the LAN" in summarize(dev)
