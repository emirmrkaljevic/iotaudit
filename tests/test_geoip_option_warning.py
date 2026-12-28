"""A --geoip file that cannot be used is reported with a warning."""

from __future__ import annotations

from scapy.all import IP, TCP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main
from iotaudit.geoip import explicit_geoip_warning

DEV = "192.168.0.50"


def _pcap(tmp_path):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether() / IP(src=DEV, dst="8.8.8.8") / TCP(sport=40000, dport=443)
                       / Raw(b"\x16\x03\x01" + b"a" * 40)])
    return path


def test_no_geoip_option_has_no_warning():
    assert explicit_geoip_warning(None) is None


def test_missing_geoip_file_warns_and_uses_default(tmp_path, capsys):
    out = tmp_path / "r.html"
    rc = main(["analyze", str(_pcap(tmp_path)), "--no-scan", "--device", DEV,
               "--geoip", str(tmp_path / "missing.mmdb"), "--out", str(out)])
    err = capsys.readouterr().err
    assert rc == 0
    assert "warning: The --geoip file" in err and "was not found" in err
    assert "default country database" in out.read_text(encoding="utf-8")


def test_geoip_file_that_is_not_a_database_warns(tmp_path, capsys):
    pytest = __import__("pytest")
    pytest.importorskip("maxminddb")
    out = tmp_path / "r.html"
    rc = main(["analyze", str(_pcap(tmp_path)), "--no-scan", "--device", DEV,
               "--geoip", str(_pcap(tmp_path)), "--out", str(out)])
    err = capsys.readouterr().err
    assert rc == 0
    assert "not a readable country database" in err


def test_bundled_database_as_geoip_has_no_warning(tmp_path, capsys):
    from iotaudit.geoip import bundled_mmdb

    db = bundled_mmdb()
    if db is None:
        return
    rc = main(["analyze", str(_pcap(tmp_path)), "--no-scan", "--device", DEV,
               "--geoip", str(db), "--out", str(tmp_path / "r.html")])
    assert rc == 0
    assert "--geoip" not in capsys.readouterr().err
