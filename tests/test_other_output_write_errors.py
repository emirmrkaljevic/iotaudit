"""Output paths that cannot be written give a short error for report, redact, export and PDF."""

from __future__ import annotations

import json

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main

DEV = "192.168.0.50"


def _audit(tmp_path):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), [Ether() / IP(src=DEV, dst="8.8.8.8") / TCP(sport=40000, dport=443)
                       / Raw(b"\x16\x03\x01" + b"a" * 40),
            Ether() / IP(src=DEV, dst="192.168.0.1") / UDP(sport=5000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="dns.google"))])
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--out", str(tmp_path / "r.html")]) == 0
    return pcap, tmp_path / "r.json"


def _blocked(tmp_path):
    """A path whose parent is a file, so nothing can be written there."""
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    return blocker / "out.txt"


def _short_error(capsys):
    err = capsys.readouterr().err
    assert "error: cannot write" in err
    assert "Traceback" not in err


def test_redacted_html_to_missing_folder(tmp_path, capsys):
    _, audit = _audit(tmp_path)
    rc = main(["report", "--redact", str(audit), "--out", str(tmp_path / "missing" / "r.html")])
    assert rc == 1
    _short_error(capsys)


def test_redacted_json_to_a_directory(tmp_path, capsys):
    _, audit = _audit(tmp_path)
    target = tmp_path / "adir"
    target.mkdir()
    rc = main(["redact", str(audit), "--out", str(target)])
    assert rc == 1
    _short_error(capsys)


def test_export_outputs_that_cannot_be_written(tmp_path, capsys):
    _, audit = _audit(tmp_path)
    for fmt in ("ha", "csv", "md"):
        rc = main(["export", str(audit), "--format", fmt, "--out", str(_blocked(tmp_path))])
        assert rc == 1
        _short_error(capsys)


def test_profile_export_to_unwritable_path(tmp_path, capsys):
    _, audit = _audit(tmp_path)
    rc = main(["profile", "export", str(audit), "1", "--out", str(_blocked(tmp_path))])
    assert rc == 1
    _short_error(capsys)


def test_pdf_output_that_is_a_directory(tmp_path, capsys):
    pytest = __import__("pytest")
    pytest.importorskip("xhtml2pdf")
    pcap, audit = _audit(tmp_path)
    target = tmp_path / "pdir.pdf"
    target.mkdir()
    rc = main(["report", "--pdf", str(audit), "--out", str(target)])
    assert rc == 1
    _short_error(capsys)
    assert target.is_dir()
    rc = main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--pdf",
               "--out", str(tmp_path / "pdir.html")])
    assert rc == 1
    _short_error(capsys)


def test_pdf_output_under_a_file(tmp_path, capsys):
    pytest = __import__("pytest")
    pytest.importorskip("xhtml2pdf")
    _, audit = _audit(tmp_path)
    rc = main(["report", "--pdf", str(audit), "--out", str(_blocked(tmp_path))])
    assert rc == 1
    _short_error(capsys)


def test_export_device_without_grade(tmp_path, capsys):
    path = tmp_path / "partial.json"
    path.write_text(json.dumps([{"ip": "192.168.0.5"}]), encoding="utf-8")
    rc = main(["export", str(path)])
    out = capsys.readouterr()
    assert rc == 0
    assert "Traceback" not in out.err
    assert json.loads(out.out)["worst_grade"] is None


def test_writable_outputs_still_work(tmp_path):
    _, audit = _audit(tmp_path)
    assert main(["redact", str(audit), "--out", str(tmp_path / "x.json")]) == 0
    assert main(["report", "--redact", str(audit), "--out", str(tmp_path / "x.html")]) == 0
    assert main(["export", str(audit), "--format", "md", "--out", str(tmp_path / "new" / "x.md")]) == 0
    assert (tmp_path / "new" / "x.md").exists()
