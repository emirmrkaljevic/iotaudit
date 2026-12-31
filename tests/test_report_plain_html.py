"""A saved JSON audit can be written as a normal HTML report."""

import json
import os
import re

import pytest

from iotaudit.cli import build_parser, main
from iotaudit.report import render_html


def _audit(tmp_path, wrapped=False, name="audit.json"):
    devices = [{
        "ip": "192.0.2.10",
        "hostname": "kitchen-camera",
        "grade": "B",
        "score": 80,
        "findings": [],
        "destinations": [],
        "dns_queries": ["api.example.com"],
    }]
    meta = {"duration": 60}
    data = {"devices": devices, "meta": meta} if wrapped else devices
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path, devices, meta if wrapped else {}


def _body(html):
    return re.sub(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", "TIME", html)


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("suffix", [".html", ".HTML", ".htm"])
def test_json_audit_writes_normal_html(tmp_path, capsys, wrapped, suffix):
    src, devices, meta = _audit(tmp_path, wrapped)
    original = src.read_bytes()
    dest = tmp_path / ("report" + suffix)
    assert main(["report", str(src), "--out", str(dest)]) == 0
    html = dest.read_text(encoding="utf-8")
    assert "192.0.2.10" in html and "kitchen-camera" in html
    assert _body(html) == _body(render_html(devices, meta))
    out = capsys.readouterr()
    assert f"HTML report written to {dest.resolve()}" in out.out
    assert "Redacted" not in out.out
    assert src.read_bytes() == original
    assert not (tmp_path / "audit.redacted.html").exists()


@pytest.mark.parametrize("kind,name", [
    ("direct", "audit.html"),
    ("direct", "audit.json"),
    ("hard", "audit.json"),
    ("symbolic", "audit.json"),
])
def test_normal_html_cannot_overwrite_input(tmp_path, capsys, kind, name):
    src, _, _ = _audit(tmp_path, name=name)
    dest = src
    if kind != "direct":
        dest = tmp_path / "alias.html"
        if kind == "hard":
            os.link(src, dest)
        else:
            dest.symlink_to(src)
    original = src.read_bytes()
    assert main(["report", str(src), "--out", str(dest)]) == 2
    assert "output path is the same as the input" in capsys.readouterr().err
    assert src.read_bytes() == original


@pytest.mark.parametrize("name", [None, "other.json", "report.pdf", "report"])
def test_report_without_flags_requires_html_output(tmp_path, capsys, name):
    src, _, _ = _audit(tmp_path)
    args = ["report", str(src)]
    if name:
        dest = tmp_path / name
        dest.write_text("keep", encoding="utf-8")
        args += ["--out", str(dest)]
    assert main(args) == 2
    assert "--out REPORT.html" in capsys.readouterr().err
    if name:
        assert (tmp_path / name).read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize("name,content", [
    ("bad.json", "not json"),
    ("wrong.json", '{"devices": 3}'),
    ("fields.json", '[{"ip": "192.0.2.10", "findings": 3}]'),
    ("old.html", "<html><body>old</body></html>"),
])
def test_invalid_input_leaves_existing_output(tmp_path, capsys, name, content):
    src = tmp_path / name
    src.write_text(content, encoding="utf-8")
    dest = tmp_path / "report.html"
    dest.write_text("keep", encoding="utf-8")
    assert main(["report", str(src), "--out", str(dest)]) == 1
    assert capsys.readouterr().err.startswith("error:")
    assert dest.read_text(encoding="utf-8") == "keep"


def test_normal_html_write_error(tmp_path, capsys):
    src, _, _ = _audit(tmp_path)
    assert main(["report", str(src), "--out", str(tmp_path / "missing" / "r.html")]) == 1
    assert "cannot write" in capsys.readouterr().err


def test_redaction_is_preserved_with_html_output(tmp_path, capsys):
    src, _, _ = _audit(tmp_path)
    dest = tmp_path / "shared.html"
    assert main(["report", str(src), "--redact", "--out", str(dest)]) == 0
    html = dest.read_text(encoding="utf-8")
    assert "192.0.2.10" not in html
    assert "Redacted HTML report written" in capsys.readouterr().out


def test_report_help_describes_normal_html(capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["report", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--out REPORT.html" in text
