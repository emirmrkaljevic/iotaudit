"""Bad web, upnp and capture options give a short error instead of a traceback."""

from __future__ import annotations

import socket

import pytest

from iotaudit.cli import main


def _err(capsys) -> str:
    err = capsys.readouterr().err
    assert "Traceback" not in err
    return err


@pytest.mark.parametrize("port", ["0", "-1", "65536", "70000"])
def test_web_port_outside_range(port, tmp_path, capsys):
    rc = main(["web", "--port", port, "--reports-dir", str(tmp_path / "reports")])
    assert rc == 2
    assert "error: --port must be between 1 and 65535." in _err(capsys)
    assert not (tmp_path / "reports").exists()


def test_web_reports_dir_under_missing_parent(tmp_path, capsys):
    blocker = tmp_path / "afile"
    blocker.write_text("x", encoding="utf-8")
    rc = main(["web", "--reports-dir", str(blocker / "reports")])
    assert rc == 1
    assert "error: cannot start the web UI" in _err(capsys)


def test_web_reports_dir_is_a_file(tmp_path, capsys):
    blocker = tmp_path / "afile"
    blocker.write_text("x", encoding="utf-8")
    rc = main(["web", "--reports-dir", str(blocker)])
    assert rc == 1
    assert "error: cannot start the web UI" in _err(capsys)


def test_web_port_already_in_use(tmp_path, capsys):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    try:
        port = sock.getsockname()[1]
        rc = main(["web", "--port", str(port), "--reports-dir", str(tmp_path / "reports")])
    finally:
        sock.close()
    assert rc == 1
    assert f"error: port {port} is already in use." in _err(capsys)


@pytest.mark.parametrize("value", ["0", "-1", "-0.5", "inf", "-inf", "nan"])
def test_upnp_timeout_not_positive(value, capsys):
    rc = main(["upnp", "--timeout=" + value])
    assert rc == 2
    assert "error: --timeout must be a number of seconds greater than 0." in _err(capsys)


def test_upnp_timeout_too_large(capsys):
    rc = main(["upnp", "--timeout", "1e300"])
    assert rc == 2
    assert "error: --timeout 1e+300 is too large." in _err(capsys)


@pytest.mark.parametrize("value", ["0", "-5"])
def test_capture_duration_below_one_second(value, capsys):
    rc = main(["capture", "--duration", value])
    err = _err(capsys)
    assert rc == 2
    assert "error: --duration must be at least 1 second." in err
    assert "I OWN THIS NETWORK" not in err
