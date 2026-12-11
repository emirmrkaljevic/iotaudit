"""LAN-only fetches must not follow redirects off the LAN or use an HTTP proxy."""

from __future__ import annotations

import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from iotaudit import identify, upnp


class Redirector(BaseHTTPRequestHandler):
    target = "http://example.com/outside.xml"
    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        Redirector.hits.append(self.path)
        if self.path == "/local":
            body = b"<html><title>Router page</title></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(302)
        self.send_header("Location", "/local" if self.path == "/hop" else Redirector.target)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def server():
    Redirector.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def test_redirect_off_the_lan_is_not_followed(server):
    status, _ = upnp._fetch(f"http://127.0.0.1:{server}/away")
    assert status == 302
    assert Redirector.hits == ["/away"]


def test_redirect_to_another_lan_path_is_followed(server):
    status, body = upnp._fetch(f"http://127.0.0.1:{server}/hop")
    assert status == 200 and b"Router page" in body


def test_http_title_does_not_follow_redirect_off_the_lan(server):
    assert identify.http_title("127.0.0.1", server, timeout=2.0) is None
    assert identify.http_title("127.0.0.1", server, timeout=2.0) is None


def test_open_local_refuses_other_schemes_and_hosts():
    for url in ("file:///etc/hostname", "ftp://192.0.2.1/x", "http://8.8.8.8/", "http://example.com/"):
        with pytest.raises(ValueError):
            upnp.open_local(urllib.request.Request(url), 1.0)


def test_proxy_variable_is_ignored(server, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    status, _ = upnp._fetch(f"http://127.0.0.1:{server}/hop")
    assert status == 200
