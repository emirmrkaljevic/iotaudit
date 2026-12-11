"""HTTP default-login check against a local fake device: open pages and odd errors are not logins."""

from __future__ import annotations

import base64
import ftplib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from iotaudit import credcheck as cc

GOOD = base64.b64encode(b"admin:admin").decode()


def make_handler(mode):
    class H(BaseHTTPRequestHandler):
        seen: list = []

        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            auth = self.headers.get("Authorization")
            H.seen.append(auth)
            if mode == "open":
                code, hdr = 200, None
            elif mode == "digest":
                code, hdr = 401, 'Digest realm="cam", nonce="abc"'
            elif auth == f"Basic {GOOD}" and mode == "basic":
                code, hdr = 200, None
            elif auth == f"Basic {GOOD}" and mode == "basic-moved":
                code, hdr = 404, None  # login passed, the page itself is missing
            else:
                code, hdr = 401, 'Basic realm="cam"'
            self.send_response(code)
            if hdr:
                self.send_header("WWW-Authenticate", hdr)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return H


def run(mode):
    handler = make_handler(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = cc.check_service("127.0.0.1", "http", srv.server_address[1], delay=0, timeout=2)
    finally:
        srv.shutdown()
        srv.server_close()
    return res, handler.seen


def test_open_page_is_not_reported_as_a_default_login():
    res, seen = run("open")
    assert not res.accepted and res.username is None
    assert "without a login" in res.error
    assert seen == [None]  # one probe without credentials, nothing else was tried
    assert res.as_finding()["severity"] == "info"


def test_real_basic_login_is_accepted():
    res, _ = run("basic")
    assert res.accepted and res.username == "admin"


def test_login_that_passes_to_a_missing_page_is_accepted():
    res, _ = run("basic-moved")
    assert res.accepted


def test_wrong_logins_are_not_accepted():
    res, _ = run("basic-none")
    assert not res.accepted and res.error is None and res.attempts == len(cc.HTTP_DEFAULTS)


def test_digest_only_device_is_skipped_with_a_reason():
    res, seen = run("digest")
    assert not res.accepted and "other than HTTP Basic" in res.error
    assert seen == [None]


@pytest.mark.parametrize("err", [ftplib.error_temp("421 too many connections"), ftplib.error_proto("bad")])
def test_ftp_server_errors_are_reported_not_raised(err):
    def factory(host, port, timeout):
        def attempt(user, pwd):
            raise err
        return attempt
    res = cc.check_service("192.0.2.10", "ftp", delay=0, attempt_factory=factory)
    assert not res.accepted and res.error
