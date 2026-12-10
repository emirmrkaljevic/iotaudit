"""A failed nmap run must be reported as a failure, never as "no open ports"."""

import subprocess

import pytest

from iotaudit import cli, scan

DEV = "192.168.0.50"
DONE = '<?xml version="1.0"?><nmaprun><host><ports>{}</ports></host></nmaprun>'
OPEN_23 = '<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'


def _patch(monkeypatch, *results):
    queue = list(results)

    def run(args, **kwargs):
        out = queue.pop(0)
        if isinstance(out, BaseException):
            raise out
        code, stdout, stderr = out
        return subprocess.CompletedProcess(args, code, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(scan.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(scan.subprocess, "run", run)


def test_udp_scan_without_root_is_an_error_not_an_empty_result(monkeypatch):
    _patch(monkeypatch, (1, "", "You requested a scan type which requires root privileges.\nQUITTING!\n"))
    with pytest.raises(RuntimeError) as err:
        scan.nmap_scan(DEV, udp=True)
    msg = str(err.value)
    assert "exit code 1" in msg
    assert "root privileges" in msg
    assert "sudo" in msg


def test_nonzero_exit_without_xml_is_an_error(monkeypatch):
    _patch(monkeypatch, (255, "", "Failed to open device eth9\n"))
    with pytest.raises(RuntimeError, match="Failed to open device"):
        scan.nmap_scan(DEV)


def test_cut_off_xml_is_an_error(monkeypatch):
    _patch(monkeypatch, (0, '<?xml version="1.0"?><nmaprun><host><ports>' + OPEN_23, ""))
    with pytest.raises(RuntimeError, match="cut off"):
        scan.nmap_scan(DEV)


def test_main_scan_timeout_is_a_runtime_error(monkeypatch):
    _patch(monkeypatch, subprocess.TimeoutExpired(["nmap"], 300))
    with pytest.raises(RuntimeError, match="did not finish"):
        scan.nmap_scan(DEV)


def test_finished_xml_with_nonzero_exit_still_counts(monkeypatch):
    _patch(monkeypatch, (1, DONE.format(OPEN_23), "Warning: something minor\n"), (0, DONE.format(""), ""))
    assert [p["port"] for p in scan.nmap_scan(DEV)] == [23]


def test_failed_second_pass_with_bad_exit_keeps_the_main_scan(monkeypatch):
    _patch(monkeypatch, (0, DONE.format(OPEN_23), ""), (1, "", "QUITTING!\n"))
    assert [p["port"] for p in scan.nmap_scan(DEV)] == [23]


def test_scan_command_prints_a_clean_error(monkeypatch, capsys):
    _patch(monkeypatch, subprocess.TimeoutExpired(["nmap"], 300))
    rc = cli.main(["scan", DEV, "--i-own-this-network"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error: nmap did not finish on 192.168.0.50" in err
    assert "Traceback" not in err
