"""LAN discovery and ARP mode must cope with a system that lacks ip, arp,
ping or sysctl (minimal installs and containers), instead of crashing."""

from iotaudit import arp, discover

PROC_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         d8:1f:12:00:00:01     *        eth0
192.168.0.50     0x1         0x2         00:03:93:00:00:02     *        eth0
192.168.0.77     0x1         0x0         00:00:00:00:00:00     *        eth0
"""

PROC_ROUTE = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
"""


def _no_tools(*args, **kwargs):
    raise FileNotFoundError(2, "No such file or directory", args[0][0] if args else "?")


def test_parse_proc_arp_skips_incomplete_entries():
    assert discover.parse_proc_arp(PROC_ARP) == {
        "192.168.0.1": "d8:1f:12:00:00:01",
        "192.168.0.50": "00:03:93:00:00:02",
    }


def test_arp_table_reads_proc_when_ip_is_missing(monkeypatch, tmp_path):
    proc = tmp_path / "arp"
    proc.write_text(PROC_ARP)
    monkeypatch.setattr(discover.platform, "system", lambda: "Linux")
    monkeypatch.setattr(discover.subprocess, "run", _no_tools)
    monkeypatch.setattr(discover, "PROC_ARP", str(proc))
    assert set(discover._arp_table()) == {"192.168.0.1", "192.168.0.50"}


def test_arp_table_is_empty_when_nothing_can_be_read(monkeypatch, tmp_path):
    monkeypatch.setattr(discover.platform, "system", lambda: "Linux")
    monkeypatch.setattr(discover.subprocess, "run", _no_tools)
    monkeypatch.setattr(discover, "PROC_ARP", str(tmp_path / "missing"))
    assert discover._arp_table() == {}


def test_ping_sweep_without_ping_is_a_no_op(monkeypatch):
    monkeypatch.setattr(discover.shutil, "which", lambda name: None)
    monkeypatch.setattr(discover.subprocess, "Popen", _no_tools)
    discover._ping_sweep("192.168.0.0/30")


def test_ping_sweep_survives_a_failed_start(monkeypatch):
    monkeypatch.setattr(discover.shutil, "which", lambda name: "/bin/ping")
    monkeypatch.setattr(discover.subprocess, "Popen", _no_tools)
    discover._ping_sweep("192.168.0.0/30")


def test_parse_proc_route_default_route():
    assert arp.parse_proc_route(PROC_ROUTE) == ("eth0", "192.168.0.1")
    assert arp.parse_proc_route(PROC_ROUTE.splitlines()[0]) == (None, None)


def test_default_gateway_and_iface_fall_back_to_proc(monkeypatch, tmp_path):
    proc = tmp_path / "route"
    proc.write_text(PROC_ROUTE)
    monkeypatch.setattr(arp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(arp.subprocess, "run", _no_tools)
    monkeypatch.setattr(arp, "PROC_ROUTE", str(proc))
    assert arp.default_gateway() == "192.168.0.1"
    import scapy.all

    monkeypatch.setattr(scapy.all.conf.route, "route", lambda *a, **k: ("", None, None))
    assert arp.resolve_iface("auto") == "eth0"


def test_default_gateway_none_without_tools_or_proc(monkeypatch, tmp_path):
    monkeypatch.setattr(arp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(arp.subprocess, "run", _no_tools)
    monkeypatch.setattr(arp, "PROC_ROUTE", str(tmp_path / "missing"))
    assert arp.default_gateway() is None


def test_ip_forwarding_uses_proc_when_sysctl_is_missing(monkeypatch, tmp_path):
    proc = tmp_path / "ip_forward"
    proc.write_text("0\n")
    monkeypatch.setattr(arp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(arp.subprocess, "run", _no_tools)
    monkeypatch.setattr(arp, "PROC_IP_FORWARD", str(proc))
    fwd = arp.IPForwarding()
    with fwd:
        assert proc.read_text().strip() == "1"
    assert proc.read_text().strip() == "0"


def test_ip_forwarding_error_is_clear_when_it_cannot_be_enabled(monkeypatch, tmp_path):
    monkeypatch.setattr(arp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(arp.subprocess, "run", _no_tools)
    monkeypatch.setattr(arp, "PROC_IP_FORWARD", str(tmp_path / "nodir" / "ip_forward"))
    try:
        arp.IPForwarding().__enter__()
    except RuntimeError as exc:
        assert "Could not enable IP forwarding" in str(exc)
    else:
        raise AssertionError("expected RuntimeError")
