"""A failed or interrupted PDF export must not damage the previous PDF."""

import os
import stat
import sys
import types

import pytest

from iotaudit.pdf import write_pdf


@pytest.fixture
def renderer(monkeypatch):
    state = {"mode": "ok"}

    def create(html, dest, encoding):
        dest.write(b"%PDF new")
        mode = state["mode"]
        if mode == "exception":
            raise ValueError("bad document")
        if mode == "disk":
            raise OSError(28, "No space left on device")
        if mode == "interrupt":
            raise KeyboardInterrupt()
        return types.SimpleNamespace(err=1 if mode == "status" else 0)

    module = types.ModuleType("xhtml2pdf")
    module.pisa = types.SimpleNamespace(CreatePDF=create)
    monkeypatch.setitem(sys.modules, "xhtml2pdf", module)
    return state


@pytest.mark.parametrize("mode", ["exception", "disk", "interrupt", "status", "replace"])
@pytest.mark.parametrize("existing", [False, True])
def test_failed_pdf_leaves_previous_file_and_no_partial_file(tmp_path, monkeypatch, renderer, mode, existing):
    dest = tmp_path / "report.pdf"
    if existing:
        dest.write_bytes(b"%PDF previous")
    renderer["mode"] = mode
    if mode == "replace":
        def fail(*args):
            raise OSError(28, "No space left on device")
        monkeypatch.setattr("iotaudit.pdf.os.replace", fail)
    expected = KeyboardInterrupt if mode == "interrupt" else RuntimeError
    with pytest.raises(expected):
        write_pdf("<html></html>", dest)
    if existing:
        assert dest.read_bytes() == b"%PDF previous"
        assert list(tmp_path.iterdir()) == [dest]
    else:
        assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a non-root POSIX user")
def test_read_only_pdf_is_not_deleted(tmp_path, renderer):
    dest = tmp_path / "report.pdf"
    dest.write_bytes(b"%PDF previous")
    dest.chmod(0o444)
    try:
        with pytest.raises(RuntimeError, match="cannot write"):
            write_pdf("<html></html>", dest)
        assert dest.read_bytes() == b"%PDF previous"
    finally:
        dest.chmod(0o644)


def test_successful_pdf_replaces_file_and_keeps_permissions(tmp_path, renderer):
    dest = tmp_path / "nested" / "report.pdf"
    write_pdf("<html></html>", dest)
    assert dest.read_bytes() == b"%PDF new"
    dest.write_bytes(b"%PDF previous")
    dest.chmod(0o600)
    write_pdf("<html></html>", dest)
    assert dest.read_bytes() == b"%PDF new"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    link = tmp_path / "link.pdf"
    link.symlink_to(dest)
    write_pdf("<html></html>", link)
    assert link.is_symlink()
    assert dest.read_bytes() == b"%PDF new"
    assert sorted(p.name for p in dest.parent.iterdir()) == ["report.pdf"]
