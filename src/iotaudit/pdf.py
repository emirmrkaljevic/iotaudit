"""Write a PDF from an iotaudit HTML report.

The renderer ships in the optional ``pdf`` extra (xhtml2pdf, pure Python).
It is imported only when a PDF is requested, so a normal install stays small.
"""

from __future__ import annotations

import errno
import logging
import os
import secrets
import stat
from pathlib import Path

PDF_INSTALL_HINT = 'PDF export needs the optional extra: pip install "iotaudit[pdf]"'

_QUIET_LOGGERS = ("xhtml2pdf", "xhtml2pdf.parser", "reportlab", "reportlab.pdfbase")


class _StatusError(Exception):
    pass


class PdfExtraMissing(RuntimeError):
    """PDF export was requested and the optional extra is not installed."""


def write_pdf(html: str, dest: str | Path) -> None:
    """Render ``html`` to ``dest``. Raise PdfExtraMissing when xhtml2pdf is absent."""
    try:
        from xhtml2pdf import pisa
    except ImportError as exc:
        raise PdfExtraMissing(PDF_INSTALL_HINT) from exc

    path = Path(dest)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"cannot write {path}: {exc.strerror or exc}") from exc
    loggers = [logging.getLogger(name) for name in _QUIET_LOGGERS]
    previous = [(lg, lg.level) for lg in loggers]
    for lg, _level in previous:
        lg.setLevel(logging.ERROR)
    temp = None
    rendering = False
    try:
        try:
            target = path.resolve() if path.is_symlink() else path
        except RuntimeError as exc:
            raise OSError(errno.ELOOP, "too many levels of symbolic links") from exc
        existing = None
        if target.is_dir():
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
        if target.exists():
            if not os.access(target, os.W_OK):
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
            existing = target.stat()
        while True:
            candidate = target.parent / f".iotaudit-{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
            except FileExistsError:
                continue
            temp = candidate
            break
        with os.fdopen(fd, "wb") as fh:
            rendering = True
            status = pisa.CreatePDF(html, dest=fh, encoding="utf-8")
            rendering = False
        if getattr(status, "err", 0):
            raise _StatusError("PDF render failed")
        if existing is not None:
            os.chmod(temp, stat.S_IMODE(existing.st_mode) & 0o777)
        os.replace(temp, target)
        temp = None
    except OSError as exc:
        raise RuntimeError(f"cannot write {path}: {exc.strerror or exc}") from exc
    except _StatusError as exc:
        raise RuntimeError(str(exc)) from None
    except Exception as exc:
        if rendering:
            raise RuntimeError(f"PDF render failed: {exc}") from exc
        raise
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass
        for lg, level in previous:
            lg.setLevel(level)
