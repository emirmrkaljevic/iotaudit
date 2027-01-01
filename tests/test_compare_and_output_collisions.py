"""An audit must keep its earlier comparison file and keep its output files separate."""

import json
import os

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from iotaudit import cli


@pytest.fixture
def files(tmp_path):
    capture = tmp_path / "capture.pcap"
    packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
              / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=40000, dport=443, flags="S"))
    wrpcap(str(capture), [Ether(bytes(packet))])
    previous = tmp_path / "previous.json"
    previous.write_text(json.dumps([{"ip": "192.0.2.10", "grade": "A", "findings": [],
                                     "destinations": [], "dns_queries": []}]), encoding="utf-8")
    return capture, previous


@pytest.mark.parametrize("target", ["json", "default-json", "html", "pdf"])
@pytest.mark.parametrize("link", ["direct", "hard", "symbolic"])
def test_analyze_keeps_earlier_comparison_audit(tmp_path, files, monkeypatch, capsys, target, link):
    capture, previous = files
    out = tmp_path / "current.html"
    extra = []
    if target == "default-json":
        out = tmp_path / "previous.html"
        dest = previous
    elif target == "json":
        dest = tmp_path / "current.json"
        extra = ["--json", str(dest)]
    elif target == "html":
        dest = out
    else:
        dest = out.with_suffix(".pdf")
        extra = ["--pdf"]

    compare = previous
    if link != "direct":
        if dest.exists():
            # Keep the earlier audit under another name and link the default output to it.
            moved = tmp_path / "earlier.json"
            previous.rename(moved)
            compare = moved
        if link == "hard":
            os.link(compare, dest)
        else:
            dest.symlink_to(compare)
    elif dest != previous:
        compare = previous.rename(dest)
    original = compare.read_bytes()

    def unexpected(*args, **kwargs):
        raise AssertionError("nothing should be read or scanned")

    monkeypatch.setattr(cli, "from_pcap", unexpected)
    rc = cli.main(["analyze", str(capture), "--device", "192.0.2.10", "--out", str(out),
                   "--compare", str(compare), *extra])
    assert rc == 2
    assert "--compare" in capsys.readouterr().err
    assert compare.read_bytes() == original


@pytest.mark.parametrize("kind", ["html-json", "default-json", "html-pdf", "json-pdf", "hard"])
def test_analyze_refuses_outputs_that_replace_each_other(tmp_path, files, capsys, kind):
    capture, _ = files
    out = tmp_path / "report.html"
    extra = []
    if kind == "html-json":
        extra = ["--json", str(out)]
    elif kind == "default-json":
        out = tmp_path / "report.json"
    elif kind == "html-pdf":
        out = tmp_path / "report.pdf"
        extra = ["--pdf"]
    elif kind == "json-pdf":
        extra = ["--pdf", "--json", str(out.with_suffix(".pdf"))]
    else:
        out.write_text("existing", encoding="utf-8")
        alias = tmp_path / "alias.json"
        os.link(out, alias)
        extra = ["--json", str(alias)]
    rc = cli.main(["analyze", str(capture), "--no-scan", "--out", str(out), *extra])
    assert rc == 2
    assert "would both be written to" in capsys.readouterr().err
    if kind == "hard":
        assert out.read_text(encoding="utf-8") == "existing"
    else:
        assert not out.exists()


def test_capture_refuses_collision_before_consent_or_capture(tmp_path, files, monkeypatch, capsys):
    _, previous = files
    original = previous.read_bytes()

    def unexpected(*args, **kwargs):
        raise AssertionError("capture should not start")

    monkeypatch.setattr(cli, "require_consent", unexpected)
    rc = cli.main(["capture", "--mode", "iface", "--no-scan", "--compare", str(previous),
                   "--out", str(tmp_path / "previous.html")])
    assert rc == 2
    assert "--compare" in capsys.readouterr().err
    assert previous.read_bytes() == original


def test_separate_outputs_keep_earlier_audit_and_can_be_replaced(tmp_path, files, capsys):
    capture, previous = files
    original = previous.read_bytes()
    out = tmp_path / "current.html"
    args = ["analyze", str(capture), "--device", "192.0.2.10", "--no-scan",
            "--out", str(out), "--compare", str(previous)]
    assert cli.main(args) in (0, 1)
    assert cli.main(args) in (0, 1)
    assert previous.read_bytes() == original
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert isinstance(json.loads(out.with_suffix(".json").read_text()), list)
