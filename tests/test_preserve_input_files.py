"""Commands must not overwrite the audit or capture file they read."""

import json
import os

import pytest

from iotaudit.cli import main


def _write(path):
    data = [{
        "ip": "192.0.2.10",
        "vendor": "Example Vendor",
        "grade": "A",
        "score": 100,
        "findings": [],
        "destinations": [],
        "dns_queries": ["api.example.com"],
    }]
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _link(alias, source, kind):
    if kind == "hard":
        os.link(source, alias)
    elif kind == "symbolic":
        alias.symlink_to(source)
    else:
        return source
    return alias


COMMANDS = [
    ["export", "--format", "csv"],
    ["export", "--format", "md"],
    ["export", "--format", "ha"],
    ["profile", "export", "1"],
    ["redact"],
    ["report", "--redact"],
    ["report", "--pdf"],
]


def _command(command, audit, out):
    if command[:2] == ["profile", "export"]:
        return ["profile", "export", str(audit), *command[2:], "--out", str(out)]
    return [command[0], str(audit), *command[1:], "--out", str(out)]


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("kind", ["direct", "hard", "symbolic"])
def test_output_cannot_replace_input(tmp_path, capsys, command, kind):
    audit = _write(tmp_path / "audit.json")
    original = audit.read_bytes()
    dest = _link(tmp_path / "alias", audit, kind)
    assert main(_command(command, audit, dest)) == 2
    assert "output path is the same as the input" in capsys.readouterr().err
    assert audit.read_bytes() == original


@pytest.mark.parametrize("fmt", ["csv", "md", "ha"])
def test_export_cannot_replace_comparison_audit(tmp_path, capsys, monkeypatch, fmt):
    audit = _write(tmp_path / "audit.json")
    previous = _write(tmp_path / "previous.json")
    original = previous.read_bytes()
    from iotaudit import ha

    def no_publish(*args, **kwargs):
        raise AssertionError("nothing should be published")

    monkeypatch.setattr(ha, "publish_ha_mqtt", no_publish)
    rc = main(["export", str(audit), "--format", fmt, "--compare", str(previous),
               "--out", str(previous), "--redact", "--ha-mqtt", "example.com"])
    assert rc == 2
    assert "output path is the same as the input" in capsys.readouterr().err
    assert previous.read_bytes() == original


@pytest.mark.parametrize("command", COMMANDS[:5])
def test_separate_output_can_still_be_replaced(tmp_path, command):
    audit = _write(tmp_path / "audit.json")
    original = audit.read_bytes()
    dest = tmp_path / "shared.txt"
    dest.write_text("old output", encoding="utf-8")
    assert main(_command(command, audit, dest)) == 0
    assert dest.read_text(encoding="utf-8") != "old output"
    assert audit.read_bytes() == original


@pytest.mark.parametrize("kind", ["json", "html", "hard", "pdf"])
def test_analyze_cannot_replace_capture(tmp_path, capsys, monkeypatch, kind):
    from iotaudit import cli

    capture = tmp_path / ("capture.pdf" if kind == "pdf" else "capture.pcap")
    capture.write_bytes(b"capture data")

    def unexpected(*args, **kwargs):
        raise AssertionError("capture should not be read")

    monkeypatch.setattr(cli, "from_pcap", unexpected)
    out = tmp_path / "report.html"
    args = ["analyze", str(capture), "--no-scan"]
    if kind == "json":
        args += ["--out", str(out), "--json", str(capture)]
    elif kind == "html":
        args += ["--out", str(capture)]
    elif kind == "hard":
        alias = tmp_path / "report.json"
        os.link(capture, alias)
        args += ["--out", str(out)]
    else:
        args += ["--out", str(capture.with_suffix(".html")), "--pdf"]
    assert main(args) == 2
    assert "output path is the same as the input" in capsys.readouterr().err
    assert capture.read_bytes() == b"capture data"
    assert not out.exists()
