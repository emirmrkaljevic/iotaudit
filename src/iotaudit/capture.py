"""Packet capture and flow extraction (DNS, TLS ClientHello/SNI, plaintext HTTP)."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import zlib
from collections.abc import Iterable

from .defrag import Defragmenter
from .hints import banner_from_payload
from .models import Flow
from .quic import InitialReader

TLS_VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
# RTSP (RFC 7826) has the same header syntax as HTTP. Cameras and recorders
# often stream over plain RTSP on port 554 or 8554 with Basic or Digest login.
RTSP_METHODS = (b"DESCRIBE ", b"ANNOUNCE ", b"SETUP ", b"PLAY ", b"PAUSE ", b"TEARDOWN ",
                b"GET_PARAMETER ", b"SET_PARAMETER ", b"REDIRECT ", b"RECORD ")
REQUEST_METHODS = HTTP_METHODS + RTSP_METHODS
_HTTP_VERSIONS = (b" HTTP/1.0", b" HTTP/1.1")


# Home LANs are almost always a /24 inside these ranges, so an address ending in
# .255 there is taken to be the subnet broadcast. Outside them it is an ordinary
# host: cloud providers hand out addresses such as x.y.z.255 from larger blocks.
_HOME_LAN_V4 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def is_broadcast_or_multicast(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_multicast or a.is_reserved or a.is_unspecified:
        return True
    if a.version == 4 and str(a).endswith(".255"):
        return any(a in net for net in _HOME_LAN_V4)
    return False


def is_private(ip: str) -> bool:

    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_multicast or a.is_link_local or a.is_loopback


# Encrypted Client Hello (RFC 9849). The outer ClientHello carries this
# extension and a public name chosen by the provider, while the real server
# name travels encrypted inside it.
ECH_EXTENSION = 0xFE0D


def parse_client_hello(payload: bytes) -> tuple[str | None, str | None]:
    """Return (tls_version, sni) if payload begins with a TLS ClientHello, else (None, None)."""
    hello = client_hello_fields(payload)
    if hello is None:
        return None, None
    return hello["version"], hello["sni"]


def client_hello_fields(payload: bytes) -> dict | None:
    """Version, server name and ECH flag of a TLS ClientHello, or None if it is not one.

    "ech" is True when the hello carries an outer encrypted_client_hello
    extension. The server name in such a hello may only be the provider's
    public name (for example a CDN's shared front name).
    """
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        version = TLS_VERSIONS.get(int.from_bytes(payload[9:11], "big"))
        i = 43
        i += 1 + payload[i]  # session id
        cs_len = int.from_bytes(payload[i:i + 2], "big")
        i += 2 + cs_len
        i += 1 + payload[i]  # compression
        ext_end = i + 2 + int.from_bytes(payload[i:i + 2], "big")
        i += 2
        sni = None
        ech = False
        while i + 4 <= min(ext_end, len(payload)):
            etype = int.from_bytes(payload[i:i + 2], "big")
            elen = int.from_bytes(payload[i + 2:i + 4], "big")
            body = payload[i + 4:i + 4 + elen]
            if etype == 0 and len(body) > 5:
                nlen = int.from_bytes(body[3:5], "big")
                # A hello cut off mid-name (the rest is in the next TCP segment)
                # must not yield a shortened name such as "api.exa".
                if 5 + nlen <= len(body):
                    sni = body[5:5 + nlen].decode("ascii", "replace")
            elif etype == 43 and len(body) > 1:  # supported_versions
                vers = [int.from_bytes(body[1 + k:3 + k], "big") for k in range(0, body[0], 2)]
                if 0x0304 in vers:
                    version = "TLS1.3"
            elif etype == ECH_EXTENSION and body[:1] == b"\x00":  # ECHClientHelloType outer
                ech = True
            i += 4 + elen
        return {"version": version, "sni": sni, "ech": ech}
    except (IndexError, ValueError):
        return None


def parse_http_host(payload: bytes) -> str | None:
    """Host header name of a plaintext HTTP request, None if not HTTP.

    Returns "" for a request without a usable name: no Host header, or a
    Host that is only an IP address. Some device firmware ends header lines
    with a bare LF, so both line endings are accepted.
    """
    if not payload.startswith(HTTP_METHODS):
        return None
    lines = payload.split(b"\n")
    if not payload.endswith(b"\n"):
        # The request was cut at a TCP segment edge or by the capture snap
        # length, so the last line may hold only part of a header value.
        lines = lines[:-1]
    for line in lines[1:20]:
        line = line.rstrip(b"\r")
        if not line:
            break
        if line.lower().startswith(b"host:"):
            return host_name(line[5:].strip().decode("ascii", "replace")) or ""
    return ""


_HTTP_AUTH_SCHEMES = {
    "basic": "HTTP Basic",
    "bearer": "HTTP Bearer",
    "digest": "HTTP Digest",
    "ntlm": "HTTP NTLM",
    "negotiate": "HTTP Negotiate",
}


_HTTP_TOKEN_HEADERS = frozenset({
    b"x-api-key", b"api-key", b"x-auth-token", b"x-access-token", b"x-token",
})
_COOKIE_AUTH_NAMES = frozenset({
    b"session",
    b"sessionid",
    b"session_id",
    b"sessid",
    b"sid",
    b"phpsessid",
    b"jsessionid",
    b"websession",
    b"auth",
    b"auth_token",
    b"authtoken",
    b"access_token",
    b"refresh_token",
    b"id_token",
    b"jwt",
    b"token",
    b"api_token",
    b"login_token",
    b"user_token",
    b"remember_token",
    b"connect.sid",
    b"aspnet_sessionid",
})
_COOKIE_EMPTY_VALS = frozenset({b"", b"deleted", b"none", b"null", b"expired"})


def _set_cookie_header_has_auth(val: bytes) -> bool:
    """True when a Set-Cookie header issues a non-empty session or auth token."""
    parts = val.split(b";")
    name, eq, raw = parts[0].partition(b"=")
    if not eq:
        return False
    key = name.strip().lower()
    if key not in _COOKIE_AUTH_NAMES and not key.startswith(b"aspsessionid"):
        return False
    cleaned = raw.strip().strip(b'"\'').lower()
    if cleaned in _COOKIE_EMPTY_VALS:
        return False
    for attr in parts[1:]:
        aname, aeq, aval = attr.partition(b"=")
        if aeq and aname.strip().lower() == b"max-age":
            try:
                if int(aval.strip()) <= 0:
                    return False
            except ValueError:
                pass
    return True


def parse_http_set_cookie_auth(payload: bytes) -> str | None:
    """'HTTP Set-Cookie' when a plaintext HTTP response sets a session or auth cookie.

    Home cameras, NVRs and smart-home hubs often issue session tokens in
    Set-Cookie headers over unencrypted HTTP. Logout/clearing responses
    (empty, deleted, expired or Max-Age<=0) and non-auth cookies are ignored.
    Cookie values are never returned or stored.
    """
    if not payload.startswith((b"HTTP/1.0 ", b"HTTP/1.1 ")):
        return None
    lines = payload.split(b"\n")
    if not payload.endswith(b"\n"):
        lines = lines[:-1]
    for line in lines[1:40]:
        line = line.rstrip(b"\r")
        if not line:
            break
        name, colon, val = line.partition(b":")
        if colon and name.strip().lower() == b"set-cookie" and _set_cookie_header_has_auth(val):
            return "HTTP Set-Cookie"
    return None


def _cookie_header_has_auth(val: bytes) -> bool:
    """True when a Cookie header carries a non-empty session or auth token."""
    for part in val.split(b";"):
        name, eq, raw = part.partition(b"=")
        if not eq:
            continue
        key = name.strip().lower()
        if key not in _COOKIE_AUTH_NAMES and not key.startswith(b"aspsessionid"):
            continue
        cleaned = raw.strip().strip(b'"\'').lower()
        if cleaned not in _COOKIE_EMPTY_VALS:
            return True
    return False
_QUERY_CRED_KEYS = frozenset({
    b"password",
    b"passwd",
    b"pwd",
    b"pass",
    b"api_key",
    b"apikey",
    b"access_token",
    b"auth_token",
    b"secret",
    b"token",
})


def _cred_field_name(key: bytes) -> bytes:
    """Normalized field name: percent-escapes decoded, lowercase, '-' read as '_'."""
    return _unquote_key(key).replace(b"-", b"_")


def _request_url_userinfo(payload: bytes) -> bool:
    """True when the request line carries user:password@ in an absolute URL."""
    first = payload.split(b"\n", 1)[0].rstrip(b"\r")
    parts = first.split(b" ")
    if len(parts) < 3:
        return False
    target = parts[1]
    scheme, sep, rest = target.partition(b"://")
    if not sep or scheme.lower() not in (b"http", b"rtsp", b"rtsps"):
        return False
    authority = rest.split(b"/", 1)[0].split(b"?", 1)[0]
    userinfo, at, _host = authority.rpartition(b"@")
    return bool(at) and b":" in userinfo and bool(userinfo.split(b":", 1)[1])


def _request_url_query_secret(payload: bytes) -> bool:
    """True when the request URL query string carries a non-empty secret param."""
    first = payload.split(b"\n", 1)[0].rstrip(b"\r")
    parts = first.split(b" ")
    if len(parts) < 3:
        return False
    target = parts[1]
    _path, qmark, query = target.partition(b"?")
    if not qmark or not query:
        return False
    query = query.split(b"#", 1)[0]
    for pair in query.split(b"&"):
        key, eq, val = pair.partition(b"=")
        if eq and _cred_field_name(key) in _QUERY_CRED_KEYS and val.strip():
            return True
    return False


def parse_http_auth_scheme(payload: bytes) -> str | None:
    """Auth scheme of an unencrypted HTTP or RTSP request, or None.

    Returns only the scheme name (such as "HTTP Basic", "RTSP Digest",
    "RTSP URL credentials", or "HTTP query credentials") and never returns or
    stores the credential value itself. When a request has both an
    Authorization header and a password in the URL, the header scheme is
    returned.
    """
    if not payload.startswith(REQUEST_METHODS):
        return None
    lines = payload.split(b"\n")
    first = lines[0].rstrip(b"\r")
    rtsp = first.endswith(b" RTSP/1.0") or first.endswith(b" RTSP/2.0")
    # SIP OPTIONS requests start with the same method word as HTTP OPTIONS.
    # A SIP request is labelled by the SIP parser only.
    if not rtsp and not first.endswith(_HTTP_VERSIONS):
        return None
    prefix = "RTSP" if rtsp else "HTTP"
    if not payload.endswith(b"\n"):
        lines = lines[:-1]
    token_header = False
    session_cookie = False
    for line in lines[1:40]:
        line = line.rstrip(b"\r")
        if not line:
            break
        low = line.lower()
        if low.startswith(b"authorization:"):
            val = line[14:].strip()
        elif low.startswith(b"proxy-authorization:"):
            val = line[20:].strip()
        else:
            name, colon, val = line.partition(b":")
            if colon:
                hname = name.strip().lower()
                if hname in _HTTP_TOKEN_HEADERS and val.strip():
                    token_header = True
                elif hname == b"cookie" and _cookie_header_has_auth(val):
                    session_cookie = True
            continue
        if not val:
            continue
        scheme = val.split(None, 1)[0].decode("ascii", "replace").lower()
        label = _HTTP_AUTH_SCHEMES.get(scheme)
        if label is None:
            return f"{prefix} Authorization"
        return prefix + label[4:]
    if token_header:
        return f"{prefix} API key header"
    # The request line is complete once any line break follows it.
    if b"\n" in payload:
        if _request_url_userinfo(payload):
            return f"{prefix} URL credentials"
        if _request_url_query_secret(payload):
            return f"{prefix} query credentials"
    if session_cookie:
        return f"{prefix} session cookie"
    return None


def parse_mqtt_connect_creds(payload: bytes) -> str | None:
    """Credential kind carried in a plaintext MQTT CONNECT packet, or None.

    Checks only the protocol header and Connect Flags byte (username and
    password bits); the username and password values are never read or stored.
    """
    if len(payload) < 12 or payload[0] != 0x10:
        return None
    # Remaining Length is 1..4 variable-length bytes (MQTT 3.1/3.1.1/5.0).
    pos = 1
    for _ in range(4):
        if pos >= len(payload):
            return None
        b = payload[pos]
        pos += 1
        if not (b & 0x80):
            break
    else:
        return None
    if pos + 2 > len(payload):
        return None
    plen = int.from_bytes(payload[pos:pos + 2], "big")
    pos += 2
    if pos + plen + 2 > len(payload):
        return None
    proto_name = payload[pos:pos + plen]
    if proto_name not in (b"MQTT", b"MQIsdp"):
        return None
    level = payload[pos + plen]
    if level not in (3, 4, 5):
        return None
    flags = payload[pos + plen + 1]
    if flags & 0x01:  # reserved bit must be 0 in MQTT CONNECT
        return None
    has_user = bool(flags & 0x80)
    has_pass = bool(flags & 0x40)
    if has_user and has_pass:
        return "MQTT username and password"
    if has_pass:
        return "MQTT password"
    if has_user:
        return "MQTT username"
    return None


_FTP_PORTS = frozenset({21, 2121})
_SMTP_PORTS = frozenset({25, 587, 2525})
FTP_LINE_MAX = 4096


def _ftp_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to an FTP port looks like the start of FTP text commands.

    Clients send USER before PASS, and a segment can end inside the PASS word,
    so any FTP-looking text is tracked.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return text[:1].isalpha()


def _ftp_auth_done(data: bytes) -> bool:
    """True once a complete FTP PASS command line has arrived.

    Earlier lines such as USER, SYST or FEAT do not end tracking, and a PASS
    line split before its line end keeps waiting for the rest.
    """
    for raw in data.split(b"\n")[:-1]:
        line = raw.rstrip(b"\r").lstrip()
        if line[:4].lower() == b"pass" and (len(line) == 4 or line[4:5] in (b" ", b"\t")):
            return True
    return False


_POP3_PORTS = frozenset({110})
_IMAP_PORTS = frozenset({143})
POP3_LINE_MAX = 4096


def _pop3_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 110 looks like the start of POP3 text commands.

    Clients send USER, or APOP and CAPA, before PASS, and a segment can end
    inside the PASS word, so any POP3-looking text is tracked.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return text[:1].isalpha()


def _pop3_sasl_kind(line: bytes) -> str | None:
    """'POP3 AUTH PLAIN' or 'POP3 AUTH LOGIN' for a POP3 AUTH command line, else None.

    A bare AUTH command only lists mechanisms and is not a login.
    """
    parts = line.strip().split(None, 2)
    if len(parts) < 2 or parts[0].lower() != b"auth":
        return None
    mech = parts[1].lower()
    if mech == b"plain":
        return "POP3 AUTH PLAIN"
    if mech == b"login":
        return "POP3 AUTH LOGIN"
    return None


def _pop3_auth_done(data: bytes) -> bool:
    """True once a complete POP3 PASS command line has arrived.

    Earlier lines such as USER or CAPA do not end tracking, and a PASS line
    split before its line end keeps waiting for the rest.
    """
    for raw in data.split(b"\n")[:-1]:
        line = raw.rstrip(b"\r").lstrip()
        if line[:4].lower() == b"pass" and (len(line) == 4 or line[4:5] in (b" ", b"\t")):
            return True
        if _pop3_sasl_kind(line) is not None:
            return True
    return False


def parse_ftp_auth(payload: bytes, dport: int) -> str | None:
    """Return 'FTP password' when a plaintext FTP PASS command is seen.

    Never reads or stores the password value. Requires either a standard FTP
    port (21, 2121) or both USER and PASS commands in the same payload.
    """
    if not payload or b"\x00" in payload[:128]:
        return None
    lines = payload.split(b"\n", 10)[:10]
    saw_user = False
    saw_pass = False
    for raw in lines:
        line = raw.rstrip(b"\r")
        if len(line) < 5:
            continue
        head = line[:5].lower()
        if head == b"user " and line[5:].strip():
            saw_user = True
        elif head == b"pass " and line[5:].strip():
            saw_pass = True
    if dport in _POP3_PORTS or dport in _IRC_PORTS:
        # POP3 and IRC use the same USER and PASS verbs; those logins are not FTP.
        return None
    if saw_pass and (dport in _FTP_PORTS or saw_user):
        return "FTP password"
    return None


SMTP_LINE_MAX = 4096


def _smtp_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to an SMTP port looks like the start of SMTP text commands.

    Clients send EHLO before AUTH, and a segment can end inside the AUTH word,
    so any SMTP-looking text is tracked.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return text[:1].isalpha()


def _smtp_auth_done(data: bytes) -> bool:
    """True once a complete SMTP AUTH PLAIN or AUTH LOGIN command line has arrived.

    Earlier lines such as EHLO do not end tracking, and an AUTH line split
    before its line end keeps waiting for the rest.
    """
    for raw in data.split(b"\n")[:-1]:
        low = raw.rstrip(b"\r").strip().lower()
        for verb in (b"auth plain", b"auth login"):
            if low == verb or low.startswith(verb + b" "):
                return True
    return False


def parse_smtp_auth(payload: bytes, dport: int) -> str | None:
    """Return the SMTP AUTH mechanism seen in plaintext, or None.

    Checks only the command verb and mechanism name (PLAIN or LOGIN) on
    cleartext SMTP ports (25, 587, 2525) and never reads or stores secrets.
    """
    if dport not in _SMTP_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    for raw in payload.split(b"\n", 10)[:10]:
        line = raw.rstrip(b"\r").strip()
        low = line.lower()
        if low == b"auth plain" or low.startswith(b"auth plain "):
            return "SMTP AUTH PLAIN"
        if low == b"auth login" or low.startswith(b"auth login "):
            return "SMTP AUTH LOGIN"
    return None


def parse_pop3_auth(payload: bytes, dport: int) -> str | None:
    """Return 'POP3 password' when a plaintext POP3 PASS command is seen.

    Checks only the command verb on port 110 (or USER+PASS together on any
    port) and never reads or stores the password value.
    """
    if dport not in _POP3_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    for raw in payload.split(b"\n", 10)[:10]:
        line = raw.rstrip(b"\r")
        if len(line) >= 5 and line[:5].lower() == b"pass " and line[5:].strip():
            return "POP3 password"
        sasl = _pop3_sasl_kind(line)
        if sasl:
            return sasl
    return None


IMAP_LINE_MAX = 4096


def _imap_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 143 looks like the start of IMAP text commands.

    Clients send CAPABILITY or STARTTLS before LOGIN, and a segment can end
    inside the tag or the command word, so any IMAP-looking text is tracked.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return text[:1].isalnum() or text[:1] == b"."


def _imap_literal_header(data: bytes, pos: int) -> tuple[int, int] | None | bool:
    """Read an IMAP literal marker such as {12}, {12+} or ~{12} at pos.

    Returns (octet count, index after the CRLF that ends the marker line), None
    when the marker is cut off, or False when there is no valid marker.
    """
    if data[pos:pos + 1] == b"~":
        pos += 1
    if data[pos:pos + 1] != b"{":
        return False
    end = data.find(b"}", pos + 1)
    if end == -1:
        return None if len(data) - pos <= 12 else False
    digits = data[pos + 1:end]
    if digits[-1:] in (b"+", b"-"):
        digits = digits[:-1]
    if not digits.isdigit() or len(digits) > 10:
        return False
    after = end + 1
    if data[after:after + 1] == b"\r":
        after += 1
    if after >= len(data):
        return None
    if data[after:after + 1] != b"\n":
        return False
    return int(digits), after + 1


def _imap_read_astring(data: bytes, pos: int) -> tuple[str, int]:
    """Read one IMAP LOGIN argument (atom, quoted string or literal) at pos.

    Returns ("value", end) for a non-empty argument, ("empty", end) for an empty
    quoted string or a zero-length literal, ("incomplete", pos) when the argument
    or a literal's octets are cut off, and ("bad", pos) when it is not an
    argument. Only the length of the argument is used; its bytes are not kept.
    """
    n = len(data)
    if pos >= n:
        return "incomplete", pos
    c = data[pos:pos + 1]
    if c == b'"':
        i = pos + 1
        empty = True
        while i < n:
            ch = data[i:i + 1]
            if ch == b"\\":
                if i + 1 >= n:
                    return "incomplete", pos
                empty = False
                i += 2
                continue
            if ch == b'"':
                return ("empty" if empty else "value"), i + 1
            if ch in (b"\r", b"\n"):
                return "bad", pos
            empty = False
            i += 1
        return "incomplete", pos
    if c in (b"{", b"~"):
        lit = _imap_literal_header(data, pos)
        if lit is None:
            return "incomplete", pos
        if lit is False:
            return "bad", pos
        size, start = lit
        if start + size > n:
            return "incomplete", pos
        return ("empty" if size == 0 else "value"), start + size
    i = pos
    while i < n and data[i:i + 1] not in b" \t\r\n()":
        i += 1
    if i == pos:
        return "bad", pos
    if i >= n:
        # The atom may continue in the next segment.
        return "incomplete", pos
    return "value", i


def _imap_skip_line_end(data: bytes, pos: int) -> int | None:
    """Index after the line end at pos, None if cut off, -1 if other bytes follow."""
    while pos < len(data) and data[pos:pos + 1] in b" \t":
        pos += 1
    if pos >= len(data):
        return None
    if data[pos:pos + 1] == b"\r":
        pos += 1
        if pos >= len(data):
            return None
    if data[pos:pos + 1] != b"\n":
        return -1
    return pos + 1


def _imap_login_state(data: bytes, pos: int) -> tuple[str, int]:
    """Check the arguments of an IMAP LOGIN command that starts at pos.

    Returns ("yes", end) when a non-empty password argument is present,
    ("no", end) when the command is complete without one, ("incomplete", pos)
    when more bytes are needed, and ("bad", pos) when the syntax is not LOGIN.
    """
    while pos < len(data) and data[pos:pos + 1] in b" \t":
        pos += 1
    user, pos = _imap_read_astring(data, pos)
    if user in ("incomplete", "bad"):
        return user, pos
    if pos < len(data) and data[pos:pos + 1] not in b" \t\r\n":
        return "bad", pos
    while pos < len(data) and data[pos:pos + 1] in b" \t":
        pos += 1
    if pos >= len(data):
        return "incomplete", pos
    if data[pos:pos + 1] in b"\r\n":
        end = _imap_skip_line_end(data, pos)
        return ("incomplete", pos) if end is None else ("no", end)
    passwd, pos = _imap_read_astring(data, pos)
    if passwd in ("incomplete", "bad"):
        return passwd, pos
    end = _imap_skip_line_end(data, pos)
    if end is None:
        return "incomplete", pos
    if end == -1:
        return "bad", pos
    return ("yes" if passwd == "value" else "no"), end


def _imap_skip_other_command(data: bytes, pos: int) -> int | None:
    """Index after the command that starts at pos, skipping literals and quoted strings.

    None means the command is cut off.
    """
    n = len(data)
    while pos < n:
        c = data[pos:pos + 1]
        if c == b'"':
            state, end = _imap_read_astring(data, pos)
            if state == "incomplete":
                return None
            pos = end if state != "bad" else pos + 1
            continue
        if c in (b"{", b"~"):
            lit = _imap_literal_header(data, pos)
            if lit is None:
                return None
            if lit:
                size, start = lit
                if start + size > n:
                    return None
                pos = start + size
                continue
        if c == b"\n":
            return pos + 1
        pos += 1
    return None


def _imap_scan(data: bytes) -> tuple[bool, bool]:
    """Scan client IMAP commands.

    Returns (LOGIN with a non-empty password seen, still waiting for more bytes).
    """
    pos = 0
    n = len(data)
    while pos < n:
        line_end = data.find(b"\n", pos)
        head = data[pos:line_end if line_end != -1 else n]
        parts = head.rstrip(b"\r").strip().split(None, 2)
        if len(parts) < 2:
            if line_end == -1:
                # A tag or command word may be cut off.
                return False, True
            pos = line_end + 1
            continue
        cmd = parts[1].lower()
        if cmd == b"login":
            arg_at = pos + head.find(parts[1]) + len(parts[1])
            state, end = _imap_login_state(data, arg_at)
            if state == "yes":
                return True, False
            if state == "incomplete":
                return False, True
            if state == "no":
                pos = end
                continue
        elif cmd == b"authenticate":
            if line_end == -1:
                return False, True
            mech = parts[2].split(None, 1)[0].lower() if len(parts) >= 3 else b""
            if mech in (b"plain", b"login"):
                return False, False
            pos = line_end + 1
            continue
        elif line_end == -1 and (b"login".startswith(cmd) or b"authenticate".startswith(cmd)):
            return False, True
        nxt = _imap_skip_other_command(data, pos)
        if nxt is None:
            return False, True
        pos = nxt
    return False, False


def _imap_auth_done(data: bytes) -> bool:
    """True once a complete IMAP LOGIN or AUTHENTICATE PLAIN command has arrived.

    Earlier lines such as CAPABILITY do not end tracking, and a login line
    split before its line end keeps waiting for the rest. A LOGIN whose user
    name or password is an IMAP literal keeps waiting until the literal octets
    and the end of the command have arrived.
    """
    found, waiting = _imap_scan(data)
    return found or not waiting


def parse_imap_auth(payload: bytes, dport: int) -> str | None:
    """Return the plaintext IMAP login method seen on port 143, or None.

    Checks only the command verb (LOGIN, AUTHENTICATE PLAIN or AUTHENTICATE
    LOGIN) after the client tag and never reads or stores credentials. LOGIN is
    also recognised when the user name or the password is sent as an IMAP literal on
    the following lines, and an empty quoted or zero-length literal password is
    not counted as a password.
    """
    if dport not in _IMAP_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    found, _waiting = _imap_scan(payload)
    if found:
        return "IMAP LOGIN"
    for raw in payload.split(b"\n", 10)[:10]:
        parts = raw.rstrip(b"\r").strip().split(None, 3)
        if len(parts) < 3:
            continue
        if parts[1].lower() == b"authenticate":
            mech = parts[2].lower()
            if mech == b"plain":
                return "IMAP AUTHENTICATE PLAIN"
            if mech == b"login":
                return "IMAP AUTHENTICATE LOGIN"
    return None


_BODY_METHODS = (b"POST ", b"PUT ", b"PATCH ")
_BODY_CRED_KEYS = _QUERY_CRED_KEYS | {b"passphrase", b"user_password", b"login_password"}
_MULTIPART_NAME = re.compile(rb'\bname\s*=\s*"?([^"\r\n;]*)"?', re.I)
_XML_CRED_ELEMENT = re.compile(
    rb"<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_-]+)\b([^>]*)>([^<]+)</(?:[A-Za-z0-9_-]+:)?\1\s*>",
    re.I,
)


def _xml_body_has_secret(body: bytes) -> bool:
    for m in _XML_CRED_ELEMENT.finditer(body):
        tag = m.group(1).strip().lower().replace(b"-", b"_")
        if tag not in _BODY_CRED_KEYS:
            continue
        attrs = m.group(2).lower()
        # OASIS WS-Security PasswordDigest sends a SHA-1 digest rather than plaintext.
        if b"passworddigest" in attrs:
            continue
        if m.group(3).strip():
            return True
    return False


def _unquote_key(key: bytes) -> bytes:
    """Lowercase form field name with percent-escapes and + decoded."""
    key = key.strip().replace(b"+", b" ")
    out = bytearray()
    i = 0
    while i < len(key):
        if key[i] == 0x25 and i + 2 < len(key):
            try:
                out.append(int(key[i + 1:i + 3], 16))
                i += 3
                continue
            except ValueError:
                pass
        out.append(key[i])
        i += 1
    return bytes(out).strip().lower()


def _form_body_has_secret(body: bytes) -> bool:
    for pair in body.split(b"&"):
        key, eq, val = pair.partition(b"=")
        if eq and _cred_field_name(key) in _BODY_CRED_KEYS and val.strip():
            return True
    return False


def _json_body_has_secret(body: bytes) -> bool:
    try:
        data = json.loads(body)
    except ValueError:
        # Cut off by a segment boundary or the snap length: fall back to a
        # scan for "key": "non-empty" or "key": number.
        for m in re.finditer(rb'"([^"\\]{1,40})"\s*:\s*(?:"([^"\\]*)"|(-?\d+))', body):
            if _cred_field_name(m.group(1)) in _BODY_CRED_KEYS and (m.group(2) or m.group(3) or b"").strip():
                return True
        return False
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for k, v in item.items():
                if isinstance(k, str) and _cred_field_name(k.strip().lower().encode()) in _BODY_CRED_KEYS:
                    if (isinstance(v, str) and v.strip()) or (isinstance(v, (int, float))
                                                              and not isinstance(v, bool)):
                        return True
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(item, list):
            stack.extend(x for x in item if isinstance(x, (dict, list)))
    return False


def _multipart_body_has_secret(body: bytes, boundary: bytes) -> bool:
    if not boundary:
        return False
    for part in body.split(b"--" + boundary):
        head, sep, value = part.replace(b"\r\n", b"\n").partition(b"\n\n")
        if not sep:
            continue
        for line in head.split(b"\n"):
            if not line.lower().startswith(b"content-disposition:"):
                continue
            m = _MULTIPART_NAME.search(line)
            if m and _cred_field_name(m.group(1)) in _BODY_CRED_KEYS and value.strip():
                return True
    return False


def _request_headers(data: bytes) -> tuple[bytes, dict[bytes, bytes], bytes] | None:
    """(request line, headers, body) of a request whose header block is complete."""
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = data.find(sep)
        if idx >= 0:
            head, body = data[:idx], data[idx + len(sep):]
            break
    else:
        return None
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    headers: dict[bytes, bytes] = {}
    for line in lines[1:60]:
        name, colon, val = line.partition(b":")
        if colon:
            headers.setdefault(name.strip().lower(), val.strip())
    return lines[0], headers, body


def http_body_expected(data: bytes) -> int | None:
    """Bytes of body a POST/PUT/PATCH request announces, or None if unknown or not one."""
    if not data.startswith(_BODY_METHODS):
        return None
    parsed = _request_headers(data)
    if parsed is None:
        return None
    _line, headers, _body = parsed
    try:
        return int(headers.get(b"content-length", b""))
    except ValueError:
        return None


def _decode_chunked(body: bytes) -> bytes:
    """Body of a chunked transfer with the chunk framing removed (RFC 9112).

    Stops at the last complete chunk when the body is cut off by a segment
    boundary or the capture snap length. Returns the body unchanged when it
    does not start with a valid chunk size.
    """
    out = bytearray()
    pos = 0
    while pos < len(body):
        end = body.find(b"\n", pos)
        if end < 0:
            return body if not out else bytes(out)
        size_text = body[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16) if size_text else -1
        except ValueError:
            size = -1
        if size < 0:
            return body if not out else bytes(out)
        if size == 0:
            break
        start = end + 1
        out += body[start:start + size]
        if start + size >= len(body):
            break
        pos = start + size
        if body[pos:pos + 2] == b"\r\n":
            pos += 2
        elif body[pos:pos + 1] == b"\n":
            pos += 1
    return bytes(out)


def _decode_content_encoding(body: bytes, encoding: bytes) -> bytes:
    """Body of a request sent with Content-Encoding gzip or deflate, decompressed.

    Only the first part is decompressed, up to HTTP_BODY_MAX bytes, so a small
    compressed body cannot expand without limit. A body that is cut off or not
    valid compressed data gives whatever could be decompressed. Other encodings
    return the body unchanged.
    """
    codings = [c.strip().lower() for c in encoding.split(b",") if c.strip()]
    if len(codings) != 1 or codings[0] not in (b"gzip", b"x-gzip", b"deflate"):
        return body
    if codings[0] == b"deflate":
        # zlib wrapper, or raw deflate from clients that leave it out.
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompressobj(wbits).decompress(body, HTTP_BODY_MAX)
            except zlib.error:
                continue
        return body
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, HTTP_BODY_MAX)
    except zlib.error:
        return body


def parse_http_body_creds(data: bytes) -> str | None:
    """'HTTP form credentials' or 'HTTP JSON credentials' when a plaintext
    POST, PUT or PATCH body carries a non-empty password or token field.

    Only field names are checked; field values are never returned or stored.
    """
    if not data.startswith(_BODY_METHODS):
        return None
    parsed = _request_headers(data)
    if parsed is None:
        return None
    line, headers, body = parsed
    if line.endswith((b" RTSP/1.0", b" RTSP/2.0")) or not body:
        return None
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        # The first chunk size sits in front of the first field, so a form
        # whose first field is the password was missed without decoding.
        body = _decode_chunked(body)
    encoding = headers.get(b"content-encoding", b"")
    if encoding:
        # A compressed login body hid its field names from the checks below.
        body = _decode_content_encoding(body, encoding)
    ctype = headers.get(b"content-type", b"").lower()
    stripped = body.lstrip()
    if b"multipart/form-data" in ctype:
        m = re.search(rb'boundary="?([^";\s]+)', headers.get(b"content-type", b""))
        boundary = m.group(1) if m else b""
        return "HTTP form credentials" if _multipart_body_has_secret(body, boundary) else None
    if b"json" in ctype or (not ctype and stripped[:1] in (b"{", b"[")):
        return "HTTP JSON credentials" if _json_body_has_secret(stripped) else None
    if b"x-www-form-urlencoded" in ctype or (not ctype and b"=" in body and b"\n" not in body.strip()):
        return "HTTP form credentials" if _form_body_has_secret(body.strip()) else None
    if b"xml" in ctype or b"soap" in ctype or (not ctype and stripped.startswith(b"<")):
        return "HTTP XML credentials" if _xml_body_has_secret(stripped) else None
    return None


_TELNET_PORTS = frozenset({23, 2323})
_TELNET_LOGIN_PROMPTS = (b"login:", b"username:", b"user name:", b"user:")
_TELNET_PASSWORD_PROMPTS = (b"password:", b"passwd:")


def strip_telnet_commands(data: bytes) -> bytes:
    """Telnet data without IAC option negotiation (RFC 854)."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != 255:
            out.append(b)
            i += 1
            continue
        if i + 1 >= n:
            break
        cmd = data[i + 1]
        if cmd == 255:
            out.append(255)
            i += 2
        elif 251 <= cmd <= 254:  # WILL, WONT, DO, DONT plus option byte
            i += 3
        elif cmd == 250:  # subnegotiation, ends with IAC SE
            j = data.find(b"\xff\xf0", i + 2)
            i = n if j < 0 else j + 2
        else:
            i += 2
    return bytes(out)


def parse_telnet_prompt(text: bytes) -> str | None:
    """'Telnet password' or 'Telnet login' in server output, or None.

    Only the prompt text is looked for; nothing the client types is read.
    """
    low = text.lower()
    if any(p in low for p in _TELNET_PASSWORD_PROMPTS):
        return "Telnet password"
    if any(p in low for p in _TELNET_LOGIN_PROMPTS):
        return "Telnet login"
    return None


_SNMP_PORTS = frozenset({161, 162})


def _ber_length(data: bytes, pos: int) -> tuple[int, int] | None:
    """(length, offset after the length bytes) of a BER length, or None."""
    if pos >= len(data):
        return None
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    if n == 0 or n > 4 or pos + 1 + n > len(data):
        return None
    return int.from_bytes(data[pos + 1:pos + 1 + n], "big"), pos + 1 + n


def parse_snmp_community(payload: bytes, sport: int, dport: int) -> str | None:
    """'SNMPv1 community string' or 'SNMPv2c community string' for an SNMP
    message on UDP 161 or 162 that carries a non-empty community, or None.

    SNMPv1 and SNMPv2c send the community string, which works as a password,
    in cleartext. Only the version and whether the community is non-empty are
    checked; the community bytes are never returned or stored. SNMPv3 has no
    community string and is not flagged.
    """
    if sport not in _SNMP_PORTS and dport not in _SNMP_PORTS:
        return None
    if len(payload) < 6 or payload[0] != 0x30:
        return None
    outer = _ber_length(payload, 1)
    if outer is None:
        return None
    pos = outer[1]
    if pos + 3 > len(payload) or payload[pos] != 0x02 or payload[pos + 1] != 0x01:
        return None
    version = payload[pos + 2]
    if version not in (0, 1):
        return None
    pos += 3
    if pos >= len(payload) or payload[pos] != 0x04:
        return None
    clen = _ber_length(payload, pos + 1)
    if clen is None or clen[0] == 0:
        return None
    return "SNMPv1 community string" if version == 0 else "SNMPv2c community string"



_SIP_METHODS = (
    b"REGISTER ",
    b"INVITE ",
    b"ACK ",
    b"BYE ",
    b"CANCEL ",
    b"OPTIONS ",
    b"SUBSCRIBE ",
    b"NOTIFY ",
    b"MESSAGE ",
    b"PUBLISH ",
    b"REFER ",
    b"INFO ",
    b"UPDATE ",
)


def parse_sip_auth(payload: bytes) -> str | None:
    """Auth scheme of a plaintext SIP request (UDP or TCP), or None.

    Smart doorbells, intercoms and VoIP phones often register or call over
    cleartext SIP (usually port 5060). Returns only the scheme label (such as
    'SIP Digest' or 'SIP Basic') and never reads or stores usernames, nonces
    or response hashes.
    """
    if not payload or not payload.startswith(_SIP_METHODS):
        return None
    lines = payload.split(b"\n")
    first = lines[0].rstrip(b"\r")
    if not first.endswith(b" SIP/2.0"):
        return None
    if not payload.endswith(b"\n"):
        lines = lines[:-1]
    for line in lines[1:40]:
        line = line.rstrip(b"\r")
        if not line:
            break
        low = line.lower()
        if low.startswith(b"authorization:"):
            val = line[14:].strip()
        elif low.startswith(b"proxy-authorization:"):
            val = line[20:].strip()
        else:
            continue
        if not val:
            continue
        scheme = val.split(None, 1)[0].decode("ascii", "replace").lower()
        label = _HTTP_AUTH_SCHEMES.get(scheme)
        if label is None:
            return "SIP Authorization"
        return "SIP" + label[4:]
    return None



def _sip_tcp_request_start(payload: bytes) -> bool:
    """True when a TCP payload starts a SIP request whose headers may continue later."""
    return payload.startswith(_SIP_METHODS)


def _sip_tcp_request_done(data: bytes) -> bool:
    """True once the SIP header block ends, or the request line shows it is not SIP."""
    if _http_headers_done(data):
        return True
    first, nl, _rest = data.partition(b"\n")
    return bool(nl) and not first.rstrip(b"\r").endswith(b" SIP/2.0")


_REDIS_PORTS = frozenset({6379})


def _resp_bulk_len(data: bytes, pos: int) -> tuple[int, int] | None:
    """Return (length, next_pos) for a RESP bulk string header '$N\r\n', or None."""
    if pos >= len(data) or data[pos:pos + 1] != b"$":
        return None
    end = data.find(b"\n", pos + 1)
    if end == -1:
        return None
    raw = data[pos + 1:end].rstrip(b"\r")
    if not raw.isdigit():
        return None
    n = int(raw)
    return n, end + 1


def _resp_bulk_arg(data: bytes, pos: int) -> tuple[int, int, int] | None:
    """(length, start, end) of the RESP bulk string argument at pos, or None.

    The end offset is just past the argument and its line break. None means the
    argument header is missing or cut off, or the argument is not fully there.
    """
    hdr = _resp_bulk_len(data, pos)
    if hdr is None:
        return None
    n, start = hdr
    if n < 0 or n > REDIS_COMMAND_MAX:
        return None
    end = start + n
    if end > len(data):
        return None
    if data[end:end + 2] == b"\r\n":
        end += 2
    elif data[end:end + 1] in (b"\r", b"\n"):
        end += 1
    return n, start, end


def _resp_command_args(data: bytes, pos: int) -> tuple[list[tuple[int, int]], int | None] | None:
    """Arguments of the RESP array command at pos as (length, start) pairs.

    Returns (arguments, position after the command), where the position is None
    when the command is cut off. Returns None when pos is not an array header
    that can start a client command.
    """
    if data[pos:pos + 1] != b"*":
        return None
    nl = data.find(b"\n", pos + 1)
    if nl == -1:
        return [], None
    raw = data[pos + 1:nl].rstrip(b"\r")
    if not raw.isdigit() or not 0 < int(raw) <= 1024:
        return None
    argc = int(raw)
    args: list[tuple[int, int]] = []
    cur = nl + 1
    for _ in range(argc):
        arg = _resp_bulk_arg(data, cur)
        if arg is None:
            return args, None
        _n, _start, cur = arg
        args.append((arg[0], arg[1]))
    return args, cur


def _resp_arg_is(data: bytes, arg: tuple[int, int], word: bytes) -> bool:
    n, start = arg
    return n == len(word) and data[start:start + n].lower() == word


def _resp_args_have_auth(data: bytes, args: list[tuple[int, int]]) -> bool:
    """True when one RESP command carries a non-empty AUTH or HELLO AUTH password."""
    if not args:
        return False
    if _resp_arg_is(data, args[0], b"auth"):
        # AUTH <pass> or AUTH <user> <pass>
        return len(args) in (2, 3) and args[-1][0] > 0
    if _resp_arg_is(data, args[0], b"hello"):
        # HELLO [protover [AUTH username password] [SETNAME clientname]]
        for i in range(1, len(args) - 2):
            if _resp_arg_is(data, args[i], b"auth") \
                    and not _resp_arg_is(data, args[i - 1], b"setname"):
                return args[i + 2][0] > 0
    return False


def _resp_cut_pos(data: bytes, pos: int, seen: int) -> int:
    """Offset of the next argument header of the command at pos after seen arguments."""
    nl = data.find(b"\n", pos + 1)
    cur = nl + 1
    for _ in range(seen):
        arg = _resp_bulk_arg(data, cur)
        if arg is None:
            return cur
        cur = arg[2]
    return cur


def _redis_resp_auth(payload: bytes) -> bool:
    """Scan RESP commands in a client payload, including pipelined ones, for AUTH."""
    pos = 0
    for _ in range(256):
        parsed = _resp_command_args(payload, pos)
        if parsed is None:
            return False
        args, nxt = parsed
        if _resp_args_have_auth(payload, args):
            return True
        if nxt is None and args and len(args) < 3 and _resp_arg_is(payload, args[0], b"auth"):
            # AUTH whose password bytes are cut off still counts by its length.
            hdr = _resp_bulk_len(payload, _resp_cut_pos(payload, pos, len(args)))
            return hdr is not None and hdr[0] > 0
        if nxt is None and len(args) >= 3 and _resp_arg_is(payload, args[0], b"hello") \
                and _resp_arg_is(payload, args[-2], b"auth") \
                and not _resp_arg_is(payload, args[-3], b"setname"):
            # HELLO ... AUTH user <password> whose password bytes are cut off.
            hdr = _resp_bulk_len(payload, _resp_cut_pos(payload, pos, len(args)))
            return hdr is not None and hdr[0] > 0
        if nxt is None or nxt <= pos or nxt >= len(payload):
            return False
        pos = nxt
    return False


def parse_redis_auth(payload: bytes, dport: int) -> str | None:
    """Return 'Redis AUTH' when a plaintext Redis AUTH command is seen on port 6379.

    Supports both RESP array commands (AUTH <pass> and Redis 6+ AUTH <user> <pass>)
    and inline AUTH commands. AUTH is also found after other commands sent in the
    same pipelined write, and in HELLO protover AUTH <user> <pass>, which Redis 6
    clients use to log in. Only checks that a non-empty password argument is
    present and never reads or stores credentials.
    """
    if dport not in _REDIS_PORTS or not payload or b"\x00" in payload[:64]:
        return None
    if payload.startswith(b"*"):
        return "Redis AUTH" if _redis_resp_auth(payload) else None
    for raw in payload.split(b"\n", 64)[:64]:
        parts = raw.rstrip(b"\r").strip().split()
        if not parts:
            continue
        if len(parts) in (2, 3) and parts[0].lower() == b"auth" and parts[-1]:
            return "Redis AUTH"
        if parts[0].lower() == b"hello":
            for i in range(1, len(parts) - 2):
                if parts[i].lower() == b"auth" and parts[i - 1].lower() != b"setname" \
                        and parts[i + 2]:
                    return "Redis AUTH"
    return None


def _redis_command_start(data: bytes) -> bool:
    if data[:1] == b"*":
        return True
    low = data[:6].lower()
    return low.startswith(b"a") or b"hello ".startswith(low)


def _redis_resp_done(data: bytes) -> bool:
    """True once pipelined RESP commands are complete enough to check for AUTH."""
    pos = 0
    for _ in range(256):
        if pos >= len(data):
            # The last command ended exactly here; a later AUTH starts its own segment.
            return True
        if data[pos:pos + 1] != b"*":
            return True
        nl = data.find(b"\n", pos + 1)
        if nl == -1:
            return len(data) - pos > 8
        raw = data[pos + 1:nl].rstrip(b"\r")
        if not raw.isdigit() or not 0 < int(raw) <= 1024:
            return True
        argc = int(raw)
        args: list[tuple[int, int]] = []
        cur = nl + 1
        cut_at = None
        for _i in range(argc):
            arg = _resp_bulk_arg(data, cur)
            if arg is None:
                cut_at = cur
                break
            cur = arg[2]
            args.append((arg[0], arg[1]))
        if cut_at is not None:
            # A cut off password still tells whether AUTH has one, from its length.
            if args and len(args) == argc - 1:
                hdr = _resp_bulk_len(data, cut_at)
                is_auth = _resp_arg_is(data, args[0], b"auth") and argc in (2, 3)
                is_hello = len(args) >= 3 and _resp_arg_is(data, args[0], b"hello") \
                    and _resp_arg_is(data, args[-2], b"auth")
                if hdr is not None and (is_auth or is_hello):
                    return True
            # Header of the next argument missing: wait unless it cannot be one.
            if cut_at < len(data) and data[cut_at:cut_at + 1] != b"$" \
                    and b"\n" in data[cut_at:]:
                return True
            return False
        if _resp_args_have_auth(data, args):
            return True
        if cur <= pos:
            return True
        pos = cur
    return True


def _redis_command_done(data: bytes) -> bool:
    """True once a Redis command is complete enough to tell whether it is AUTH with a password.

    For RESP arrays that is the password length header, looking past other
    commands pipelined in front of AUTH; for inline commands, the end of the
    line. Commands that cannot be AUTH are done at once.
    """
    if data[:1] == b"*":
        return _redis_resp_done(data)
    low = data[:6].lower()
    if b"hello ".startswith(low):
        return b"\n" in data
    low = data[:5].lower()
    if not (b"auth ".startswith(low) or low == b"auth "):
        return True
    return b"\n" in data


_LDAP_PORTS = frozenset({389})


def _ldap_message_start(data: bytes) -> bool:
    return data[:1] == b"\x30"


def _ldap_message_done(data: bytes) -> bool:
    """True once the LDAP message in ``data`` is whole, or cannot be one."""
    if data[:1] != b"\x30":
        return True
    if len(data) < 2:
        return False
    outer = _ber_length(data, 1)
    if outer is None:
        first = data[1]
        n = first & 0x7F
        if (first & 0x80) and 1 <= n <= 4 and len(data) < 2 + n:
            return False  # long-form length is cut off
        return True
    if outer[0] > LDAP_MESSAGE_MAX:
        return True
    return len(data) >= outer[1] + outer[0]


def parse_ldap_simple_bind(payload: bytes, port: int) -> str | None:
    """'LDAP simple bind' for a cleartext LDAP BindRequest with a password, or None.

    Printers, scanners, NAS devices and smart-home servers often authenticate
    to a local directory over TCP port 389 without StartTLS or LDAPS. Only
    non-empty simple bind credentials (BER tag 0x80) are flagged; anonymous
    binds (zero-length password) and SASL binds are ignored. Neither the bind
    DN nor the password is ever returned or stored.
    """
    if port not in _LDAP_PORTS or len(payload) < 14 or payload[0] != 0x30:
        return None
    outer = _ber_length(payload, 1)
    if outer is None:
        return None
    pos = outer[1]
    # messageID: INTEGER (0x02)
    if pos >= len(payload) or payload[pos] != 0x02:
        return None
    mid = _ber_length(payload, pos + 1)
    if mid is None or mid[0] == 0:
        return None
    pos = mid[1] + mid[0]
    # protocolOp: [APPLICATION 0] BindRequest (0x60)
    if pos >= len(payload) or payload[pos] != 0x60:
        return None
    bind = _ber_length(payload, pos + 1)
    if bind is None:
        return None
    pos = bind[1]
    # version: INTEGER (0x02), length 1, version 2 or 3
    if pos + 3 > len(payload) or payload[pos] != 0x02 or payload[pos + 1] != 0x01:
        return None
    if payload[pos + 2] not in (2, 3):
        return None
    pos += 3
    # name (bind DN): OCTET STRING (0x04)
    if pos >= len(payload) or payload[pos] != 0x04:
        return None
    dn = _ber_length(payload, pos + 1)
    if dn is None:
        return None
    pos = dn[1] + dn[0]
    # authentication: [0] simple OCTET STRING (0x80) with non-empty password
    if pos >= len(payload) or payload[pos] != 0x80:
        return None
    pw = _ber_length(payload, pos + 1)
    if pw is None or pw[0] == 0 or pw[1] + pw[0] > len(payload):
        return None
    return "LDAP simple bind"


_AMQP_PORTS = frozenset({5672})
_AMQP_PROTOCOL_HEADER = b"AMQP\x00\x00\x09\x01"


def _amqp_after_protocol_header(payload: bytes) -> bytes:
    """Drop the 8-byte AMQP 0-9-1 protocol header when it shares a segment with the next frame."""
    if payload.startswith(_AMQP_PROTOCOL_HEADER):
        return payload[len(_AMQP_PROTOCOL_HEADER):]
    return payload


def _amqp_frame_start(payload: bytes) -> bool:
    """True when a payload on port 5672 begins an AMQP protocol header or method frame."""
    if payload.startswith(b"AMQP") and len(payload) < 8:
        return True
    rest = _amqp_after_protocol_header(payload)
    if payload.startswith(b"AMQP") and rest == payload:
        return False
    if payload.startswith(_AMQP_PROTOCOL_HEADER) and not rest:
        return False  # header alone; the Start-Ok frame arrives in its own later segment
    return rest[:1] == b"\x01"


def _amqp_frame_done(data: bytes) -> bool:
    """True once the AMQP method frame in ``data`` is whole, or cannot be one."""
    if data.startswith(b"AMQP"):
        if len(data) < 8:
            return False
        if not data.startswith(_AMQP_PROTOCOL_HEADER):
            return True
        data = data[8:]
        if not data:
            return False
    if data[:1] != b"\x01":
        return True
    if len(data) < 7:
        return False
    size = int.from_bytes(data[3:7], "big")
    if size > AMQP_FRAME_MAX:
        return True
    return len(data) >= 7 + size + 1


def parse_amqp_auth(payload: bytes, port: int) -> str | None:
    """'AMQP PLAIN' or 'AMQP AMQPLAIN' for a cleartext AMQP 0-9-1 Start-Ok frame, or None.

    Smart-home hubs and local automation bridges often connect to RabbitMQ or
    other AMQP brokers on TCP port 5672 without TLS. Checks only the
    Connection.Start-Ok (class 10, method 11) frame header, mechanism name and
    presence of a non-empty password; usernames and passwords are never
    returned or stored.
    """
    if port not in _AMQP_PORTS:
        return None
    payload = _amqp_after_protocol_header(payload)
    if len(payload) < 20:
        return None
    if payload[0] != 0x01 or payload[1] != 0x00 or payload[2] != 0x00:
        return None
    size = int.from_bytes(payload[3:7], "big")
    if size < 12 or 7 + size >= len(payload) or payload[7 + size] != 0xCE:
        return None
    pos = 7
    end = 7 + size
    if int.from_bytes(payload[pos:pos + 2], "big") != 10:
        return None
    if int.from_bytes(payload[pos + 2:pos + 4], "big") != 11:
        return None
    pos += 4
    # Skip client-properties field table (4-byte length + bytes)
    if pos + 4 > end:
        return None
    tbl_len = int.from_bytes(payload[pos:pos + 4], "big")
    pos += 4 + tbl_len
    # mechanism: shortstr (1-byte length + bytes)
    if pos >= end:
        return None
    mlen = payload[pos]
    pos += 1
    if pos + mlen > end:
        return None
    mech = payload[pos:pos + mlen]
    pos += mlen
    # response: longstr (4-byte length + bytes)
    if pos + 4 > end:
        return None
    rlen = int.from_bytes(payload[pos:pos + 4], "big")
    pos += 4
    if rlen == 0 or pos + rlen > end:
        return None
    resp = payload[pos:pos + rlen]
    if mech == b"PLAIN":
        parts = resp.split(b"\x00")
        if len(parts) >= 3 and parts[2]:
            return "AMQP PLAIN"
        return None
    if mech == b"AMQPLAIN":
        if b"PASSWORD" in resp:
            return "AMQP AMQPLAIN"
        return None
    return None


_POSTGRES_PORTS = frozenset({5432})
POSTGRES_PASSWORD_MAX = 4096
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")


def _postgres_password_start(payload: bytes) -> bool:
    """True when a TCP payload to port 5432 starts a PostgreSQL PasswordMessage."""
    if not payload or payload[0] != 0x70:
        return False
    if len(payload) < 5:
        return True
    msg_len = int.from_bytes(payload[1:5], "big")
    return 6 <= msg_len <= POSTGRES_PASSWORD_MAX


def _postgres_password_done(data: bytes) -> bool:
    """True when a PostgreSQL PasswordMessage has all declared bytes (or is invalid)."""
    if len(data) < 5:
        return False
    msg_len = int.from_bytes(data[1:5], "big")
    if msg_len < 6 or msg_len > POSTGRES_PASSWORD_MAX:
        return True
    return len(data) >= 1 + msg_len


def parse_postgres_auth(payload: bytes, dport: int) -> str | None:
    """'PostgreSQL cleartext password' for a plaintext PasswordMessage on port 5432.

    Excludes MD5 hashes and SCRAM SASL exchanges. Never returns or stores the
    password bytes.
    """
    if dport not in _POSTGRES_PORTS or len(payload) < 7 or payload[0] != 0x70:
        return None
    msg_len = int.from_bytes(payload[1:5], "big")
    if msg_len < 6 or msg_len > POSTGRES_PASSWORD_MAX or len(payload) < 1 + msg_len:
        return None
    body = payload[5:1 + msg_len]
    if not body.endswith(b"\x00") or b"\x00" in body[:-1]:
        return None
    raw = body[:-1]
    if not raw:
        return None
    if len(raw) == 35 and raw.startswith(b"md5") and all(b in _HEX_BYTES for b in raw[3:]):
        return None
    if raw.startswith(b"SCRAM-") or (raw.startswith(b"c=") and b",r=" in raw and b",p=" in raw):
        return None
    if any(b < 0x20 or b == 0x7F for b in raw):
        return None
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return "PostgreSQL cleartext password"


_SOCKS5_PORTS = frozenset({1080})


def parse_socks5_auth(payload: bytes, dport: int) -> str | None:
    """'SOCKS5 username and password' for RFC 1929 cleartext login on port 1080.

    Requires exact subnegotiation framing (ver=1, non-empty printable UTF-8
    username and password). Never returns or stores credential bytes.
    """
    if dport not in _SOCKS5_PORTS or len(payload) < 5 or payload[0] != 0x01:
        return None
    ulen = payload[1]
    if ulen == 0 or 2 + ulen + 1 > len(payload):
        return None
    plen = payload[2 + ulen]
    if plen == 0 or len(payload) != 3 + ulen + plen:
        return None
    uname = payload[2:2 + ulen]
    passwd = payload[3 + ulen:]
    for field in (uname, passwd):
        if any(b < 0x20 or b == 0x7F for b in field):
            return None
        try:
            field.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return "SOCKS5 username and password"


SOCKS5_AUTH_MAX = 3 + 255 + 255


def _socks5_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 1080 begins an RFC 1929 username/password message."""
    if not payload or payload[0] != 0x01:
        return False
    # A zero username length is never a valid RFC 1929 message.
    return len(payload) < 2 or payload[1] != 0


def _socks5_auth_size(data: bytes) -> int | None:
    """Declared size of an RFC 1929 message once its length bytes are known, else None."""
    if len(data) < 2:
        return None
    ulen = data[1]
    if ulen == 0:
        return 2
    if len(data) < 3 + ulen:
        return None
    return 3 + ulen + data[2 + ulen]


def _socks5_auth_done(data: bytes) -> bool:
    """True once the whole RFC 1929 message has arrived, or it cannot be one."""
    if len(data) < 2:
        return False
    if data[1] == 0:
        return True
    if len(data) >= 3 + data[1] and data[2 + data[1]] == 0:
        return True  # empty password: nothing to flag
    size = _socks5_auth_size(data)
    return size is not None and len(data) >= size


_STOMP_PORTS = frozenset({61613})
_STOMP_CONNECT_PREFIXES = (b"CONNECT\n", b"CONNECT\r\n", b"STOMP\n", b"STOMP\r\n")
STOMP_FRAME_MAX = 4096


def _stomp_frame_start(payload: bytes) -> bool:
    """True when a TCP payload to port 61613 begins a STOMP CONNECT/STOMP frame."""
    return payload.startswith(_STOMP_CONNECT_PREFIXES)


def _stomp_frame_done(data: bytes) -> bool:
    """True once the STOMP frame header block or NUL terminator has arrived."""
    return _http_headers_done(data) or b"\x00" in data


def parse_stomp_auth(payload: bytes, dport: int) -> str | None:
    """'STOMP passcode' when a plaintext STOMP CONNECT/STOMP frame sends a passcode.

    Covers RabbitMQ STOMP and ActiveMQ bridges on TCP port 61613. Empty or
    missing passcode headers are ignored. Never returns or stores credentials.
    """
    if dport not in _STOMP_PORTS or not payload.startswith(_STOMP_CONNECT_PREFIXES):
        return None
    head = payload.split(b"\x00", 1)[0]
    lines = head.split(b"\n")
    if not payload.endswith(b"\n") and b"\x00" not in payload:
        lines = lines[:-1]
    for raw in lines[1:40]:
        line = raw.rstrip(b"\r")
        if not line:
            break
        key, colon, val = line.partition(b":")
        if colon and key.strip().lower() == b"passcode" and val.strip():
            return "STOMP passcode"
    return None


_NATS_PORTS = frozenset({4222})
NATS_CONNECT_MAX = 4096


def _nats_connect_start(payload: bytes) -> bool:
    """True when a TCP payload to port 4222 begins a NATS CONNECT line."""
    return len(payload) >= 8 and payload[:7].upper() == b"CONNECT" and payload[7:8] in (b" ", b"\t")


def _nats_connect_done(data: bytes) -> bool:
    """True once the NATS CONNECT line terminator has arrived."""
    return b"\n" in data


def parse_nats_auth(payload: bytes, dport: int) -> str | None:
    """'NATS CONNECT' when a plaintext NATS CONNECT frame sends a token, password or JWT.

    Covers IoT edge gateways and smart-home telemetry bridges on TCP port 4222.
    Anonymous or empty-credential CONNECT frames are ignored. Never returns or
    stores credentials.
    """
    if dport not in _NATS_PORTS or not _nats_connect_start(payload) or b"\x00" in payload[:128]:
        return None
    line = payload.split(b"\n", 1)[0].rstrip(b"\r")
    body = line[7:].strip()
    if not (body.startswith(b"{") and body.endswith(b"}")):
        return None
    try:
        obj = json.loads(body.decode("utf-8", "strict"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    # The NATS server decodes CONNECT options with encoding/json, which matches
    # field names case-insensitively, so "Pass" or "AUTH_TOKEN" log in too.
    # When keys differ only by case, the last one wins, as in encoding/json.
    fields: dict[str, object] = {}
    for key, value in obj.items():
        fields[key.lower()] = value
    for field in ("auth_token", "pass", "jwt"):
        val = fields.get(field)
        if isinstance(val, str) and val.strip():
            return "NATS CONNECT"
    return None


_XMPP_PORTS = frozenset({5222})
XMPP_AUTH_MAX = 4096
_XMPP_AUTH_RE = re.compile(
    rb"<(?:[A-Za-z_][\w.-]*:)?auth\b([^>]*)>(.*?)</(?:[A-Za-z_][\w.-]*:)?auth\s*>",
    re.IGNORECASE | re.DOTALL,
)
_XMPP_AUTH_CLOSE_RE = re.compile(rb"</(?:[A-Za-z_][\w.-]*:)?auth\s*>", re.IGNORECASE)
_XMPP_MECH_PLAIN_RE = re.compile(rb"""\bmechanism\s*=\s*(?:"PLAIN"|'PLAIN')""", re.IGNORECASE)


def _xmpp_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 5222 looks like XMPP XML.

    Clients often pipeline the opening <stream:stream> header and the <auth>
    stanza, so the stanza need not be at the start of the segment.
    """
    if not payload or b"\x00" in payload[:128]:
        return False
    return payload.lstrip()[:1] == b"<"


def _xmpp_auth_done(data: bytes) -> bool:
    """True once the closing </auth> tag has arrived."""
    return _XMPP_AUTH_CLOSE_RE.search(data) is not None


def parse_xmpp_auth(payload: bytes, dport: int) -> str | None:
    """'XMPP SASL PLAIN' when a plaintext XMPP <auth mechanism='PLAIN'> sends a password.

    Covers smart-home bridges and IoT alert clients on TCP port 5222 without
    STARTTLS. SCRAM, EXTERNAL and empty-password stanzas are ignored. Never
    returns or stores credentials.
    """
    if dport not in _XMPP_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    m = _XMPP_AUTH_RE.search(payload)
    if not m or not _XMPP_MECH_PLAIN_RE.search(m.group(1)):
        return None
    b64 = b"".join(m.group(2).split())
    if not b64 or b64 == b"=":
        return None
    try:
        decoded = base64.b64decode(b64, validate=True)
    except ValueError:
        return None
    parts = decoded.split(b"\x00")
    if len(parts) == 3 and parts[2].strip():
        return "XMPP SASL PLAIN"
    return None


_IRC_PORTS = frozenset({6667})
IRC_LINE_MAX = 4096


_IRC_TEXT_COMMAND = re.compile(rb"^(?:@\S+ )?:?[A-Za-z]")


def _irc_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 6667 looks like the start of IRC text commands.

    Registration often sends CAP, NICK or USER before PASS, so any IRC-looking
    first segment is tracked, not only one that begins with a login command.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return _IRC_TEXT_COMMAND.match(text) is not None


def _irc_strip_prefix(line: bytes) -> bytes:
    """IRC line without IRCv3 message tags and an optional source prefix."""
    while line.startswith((b"@", b":")):
        _prefix, space, rest = line.partition(b" ")
        if not space:
            return b""
        line = rest.lstrip()
    return line


def _irc_sasl_plain_response(data: bytes) -> bool:
    """True once a SASL PLAIN exchange in IRC client data carries a password.

    After AUTHENTICATE PLAIN the client sends its base64 response in one or
    more AUTHENTICATE lines. Only complete response lines are checked.
    """
    plain = False
    chunks: list[bytes] = []
    for raw in data.split(b"\n")[:-1]:
        line = _irc_strip_prefix(raw.rstrip(b"\r").strip())
        parts = line.split(None, 2)
        if len(parts) < 2 or parts[0].lower() != b"authenticate":
            continue
        arg = parts[1].lstrip(b":")
        if not plain:
            plain = arg.lower() == b"plain" and len(parts) == 2
            continue
        if len(parts) != 2:
            plain, chunks = False, []
            continue
        if arg == b"*":
            # The client aborted the exchange.
            plain, chunks = False, []
            continue
        if arg != b"+":
            chunks.append(arg)
        if arg == b"+" or len(arg) < 400:
            # A chunk shorter than 400 bytes, or a "+", ends the response.
            if _sasl_plain_has_password(b"".join(chunks)):
                return True
            plain, chunks = False, []
    return False


def _irc_auth_done(data: bytes) -> bool:
    """True once a complete IRC login command line has arrived.

    Earlier lines such as CAP LS or NICK do not end tracking, and a login
    command split before its line end keeps waiting for the rest. After
    AUTHENTICATE PLAIN, tracking continues until the SASL response lines end.
    """
    for line in data.split(b"\n")[:-1]:
        parts = line.strip().split()
        if parts and parts[0].startswith(b"@"):
            parts = parts[1:]
        if parts and parts[0].startswith(b":"):
            parts = parts[1:]
        if not parts:
            continue
        cmd = parts[0].lower()
        if cmd in (b"pass", b"oper"):
            return True
        if cmd in (b"nickserv", b"ns") and len(parts) >= 2 and parts[1].lower() == b"identify":
            return True
        if cmd == b"privmsg" and len(parts) >= 2 and parts[1].lower() == b"nickserv":
            return True
    return _irc_sasl_plain_response(data)


def parse_irc_auth(payload: bytes, dport: int) -> str | None:
    """IRC credential kind when a plaintext IRC login sends a password.

    Returns 'IRC password' for PASS, OPER or NickServ IDENTIFY, and 'IRC SASL
    PLAIN' when a SASL PLAIN exchange after AUTHENTICATE PLAIN carries a
    password. Covers alert bots, scripts and compromised IoT devices on TCP
    port 6667. Empty passwords and normal channel traffic are ignored. Never
    returns or stores credentials.
    """
    if dport not in _IRC_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    for raw in payload.split(b"\n", 20)[:20]:
        line = raw.rstrip(b"\r").strip()
        if not line:
            continue
        # IRCv3 message tags and an optional source prefix come before the command.
        while line.startswith((b"@", b":")):
            _prefix, space, rest = line.partition(b" ")
            if not space:
                line = b""
                break
            line = rest.lstrip()
        if not line:
            continue
        tokens = line.split(None, 3)
        cmd = tokens[0].lower()
        if cmd == b"pass" and len(tokens) >= 2:
            if tokens[1].lstrip(b":").strip():
                return "IRC password"
        elif cmd == b"oper" and len(tokens) >= 3:
            if tokens[2].lstrip(b":").strip():
                return "IRC password"
        elif cmd in (b"nickserv", b"ns") and len(tokens) >= 3 and tokens[1].lower() == b"identify":
            if tokens[2].lstrip(b":").strip():
                return "IRC password"
        elif cmd == b"privmsg" and len(tokens) >= 3 and tokens[1].lower() == b"nickserv":
            rest = line.split(None, 2)[2].lstrip(b":").strip()
            rparts = rest.split(None, 2)
            if len(rparts) >= 2 and rparts[0].lower() == b"identify" and rparts[1].strip():
                return "IRC password"
    if _irc_sasl_plain_response(payload):
        return "IRC SASL PLAIN"
    return None


_NNTP_PORTS = frozenset({119})
NNTP_LINE_MAX = 4096


def _nntp_auth_start(payload: bytes) -> bool:
    """True when a TCP payload to port 119 looks like the start of NNTP text commands.

    Clients may send MODE READER or CAPABILITIES before AUTHINFO, and a segment
    can end inside the AUTHINFO word, so any NNTP-looking text is tracked.
    """
    text = payload.lstrip()
    if not text or b"\x00" in payload[:128]:
        return False
    return text[:1].isalpha()


def _nntp_sasl_plain_without_response(parts: list[bytes]) -> bool:
    """True for a complete AUTHINFO SASL PLAIN line that carries no initial response."""
    return (len(parts) == 3 and parts[0].lower() == b"authinfo"
            and parts[1].lower() == b"sasl" and parts[2].lower() == b"plain")


def _nntp_auth_done(data: bytes) -> bool:
    """True once a complete NNTP AUTHINFO PASS or SASL login has arrived.

    AUTHINFO USER and other earlier lines do not end tracking. A two-step
    AUTHINFO SASL PLAIN without an initial response is complete only after the
    client's next line, which carries the base64 response.
    """
    lines = data.split(b"\n")
    complete = lines[:-1]
    for i, raw in enumerate(complete):
        parts = raw.rstrip(b"\r").strip().split(None, 3)
        if len(parts) < 2 or parts[0].lower() != b"authinfo":
            continue
        sub = parts[1].lower()
        if sub == b"pass":
            return True
        if sub == b"sasl":
            if _nntp_sasl_plain_without_response(parts):
                # Done once the response line after it has its own line end.
                return i + 1 < len(complete)
            return True
    return False


def parse_nntp_auth(payload: bytes, dport: int) -> str | None:
    """'NNTP AUTHINFO' when plaintext NNTP AUTHINFO PASS or SASL PLAIN sends a password.

    Covers NAS and homelab Usenet clients talking to NNTP servers on TCP port
    119 without TLS. AUTHINFO USER alone and empty passwords are ignored. Never
    returns or stores credentials.
    """
    if dport not in _NNTP_PORTS or not payload or b"\x00" in payload[:128]:
        return None
    lines = payload.split(b"\n", 20)[:20]
    ends_with_newline = payload.endswith(b"\n")
    for i, raw in enumerate(lines):
        parts = raw.rstrip(b"\r").strip().split(None, 3)
        if len(parts) < 3 or parts[0].lower() != b"authinfo":
            continue
        sub = parts[1].lower()
        if sub == b"pass" and parts[2].strip():
            return "NNTP AUTHINFO"
        if sub == b"sasl" and parts[2].lower() == b"plain":
            if len(parts) >= 4:
                b64 = parts[3].strip()
            elif _nntp_line_complete(lines, i + 1, ends_with_newline):
                # Two-step SASL: the response is the client's next complete line.
                b64 = lines[i + 1].rstrip(b"\r").strip()
            else:
                continue
            if _sasl_plain_has_password(b64):
                return "NNTP AUTHINFO"
    return None


def _nntp_line_complete(lines: list[bytes], index: int, ends_with_newline: bool) -> bool:
    """True when ``lines[index]`` exists and is terminated by a line end."""
    if index >= len(lines):
        return False
    return index < len(lines) - 1 or ends_with_newline


def _sasl_plain_has_password(b64: bytes) -> bool:
    """True when a base64 SASL PLAIN response decodes to authzid, authcid and a password.

    Only the presence of a non-empty password is reported; the value is not kept.
    """
    if not b64 or b64 == b"=":
        return False
    try:
        decoded = base64.b64decode(b64, validate=True)
    except ValueError:
        return False
    parts = decoded.split(b"\x00")
    return len(parts) == 3 and bool(parts[2].strip())


def _cleartext_auth_kinds(payload: bytes, port: int, request: bytes | None = None,
                         mqtt: bytes | None = None, sport: int | None = None,
                         binary: bytes | None = None) -> list[str]:
    """Credential kinds carried in the clear in one TCP payload, as labels only.

    Secret values are never returned. ``port`` is the destination port of the
    payload and ``sport`` its source port.
    """
    kinds = []
    auth = parse_http_auth_scheme(request or payload)
    if auth:
        kinds.append(auth)
    body_auth = parse_http_body_creds(request or payload)
    if body_auth:
        kinds.append(body_auth)
    mqtt_auth = parse_mqtt_connect_creds(mqtt or payload)
    if mqtt_auth:
        kinds.append(mqtt_auth)
    for extra_auth in (
        parse_ftp_auth(binary or payload, port),
        parse_smtp_auth(binary or payload, port),
        parse_pop3_auth(binary or payload, port),
        parse_imap_auth(binary or payload, port),
        parse_sip_auth(request or payload),
        parse_redis_auth(binary or payload, port),
        parse_ldap_simple_bind(binary or payload, port),
        parse_amqp_auth(binary or payload, port),
        parse_http_set_cookie_auth(request or payload),
        parse_postgres_auth(binary or payload, port),
        parse_socks5_auth(binary or payload, port),
        parse_stomp_auth(binary or payload, port),
        parse_nats_auth(binary or payload, port),
        parse_xmpp_auth(binary or payload, port),
        parse_irc_auth(binary or payload, port),
        parse_nntp_auth(binary or payload, port),
    ):
        if extra_auth:
            kinds.append(extra_auth)
    return kinds


def mqtt_connect_header_end(payload: bytes) -> int | None:
    """Offset just past the Connect Flags byte of an MQTT CONNECT, or None.

    None means the bytes so far cannot be an MQTT CONNECT. A value larger than
    len(payload) means the header is cut off and continues in the next segment.
    """
    if not payload or payload[0] != 0x10:
        return None
    pos = 1
    for _ in range(4):
        if pos >= len(payload):
            return len(payload) + 1
        b = payload[pos]
        pos += 1
        if not (b & 0x80):
            break
    else:
        return None
    if pos + 2 > len(payload):
        return len(payload) + 1
    plen = int.from_bytes(payload[pos:pos + 2], "big")
    if plen not in (4, 6):  # "MQTT" or "MQIsdp"
        return None
    name_end = pos + 2 + plen
    if name_end > len(payload):
        known = payload[pos + 2:]
        if not (b"MQTT".startswith(known) or b"MQIsdp".startswith(known)):
            return None
        return name_end + 2
    if payload[pos + 2:name_end] not in (b"MQTT", b"MQIsdp"):
        return None
    return name_end + 2


def host_name(value: str | None) -> str | None:
    """Lowercase DNS name from a Host header or SNI value, without port or trailing dot.

    None for an empty value or an IP literal such as 192.0.2.7:8080 or
    [2001:db8::1]:80, which names no domain.
    """
    host = (value or "").strip().lower()
    if host.startswith("["):
        return None  # bracketed IPv6 literal, with or without a port
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def build_bpf(target_ip: str | None, device_mac: str | None = None, ipv6: bool = True) -> str | None:
    """BPF that captures the focused device's IPv4 *and* its IPv6 + NDP.

    `ether host <mac>` grabs both address families for the device once ARP/NDP spoofing routes
    them through us; `icmp6` additionally grabs multicast neighbor-discovery so we can tell when
    a phone<->device stream is negotiated over IPv6 link-local even if its media never reaches us.
    """
    parts: list[str] = []
    if target_ip:
        parts.append(f"host {target_ip}")
    from .enrich import normalize_mac

    mac = normalize_mac(device_mac)
    if mac:
        parts.append(f"ether host {mac}")
    if ipv6:
        parts.append("icmp6")
    if not parts:
        return None
    return " or ".join(f"({p})" for p in parts)


# A ClientHello with a post-quantum key share (X25519MLKEM768, about 1.2 KB)
# no longer fits in one TCP segment, and the server name can land in the
# second one. Segments are joined up to this size, for a bounded number of
# connections at a time.
TLS_HELLO_MAX = 16384
TLS_PENDING_MAX = 256

# A plaintext HTTP request is usually small, but a segment boundary can fall
# inside the Host line or before it. Header blocks are joined up to this size.
HTTP_HEAD_MAX = 16384
HTTP_PENDING_MAX = 256

# DNS over TCP prefixes each message with its 2-byte length. A resolver falls
# back to TCP when a UDP answer is truncated (large DNSSEC answers, many
# records), and one TCP segment can carry more than one message.
DNS_TCP_PENDING_MAX = 256
DNS_TCP_MESSAGES_MAX = 64

# An MQTT CONNECT can be split across TCP segments, and the Connect Flags byte
# that shows a username or password can land in a later segment.
MQTT_PENDING_MAX = 256
MQTT_CONNECT_HEAD_MAX = 64

# Streams of split plaintext messages (SIP over TCP and similar) kept at once.
STREAM_PENDING_MAX = 256

# Largest LDAP message joined across TCP segments.
LDAP_MESSAGE_MAX = 16384

# Largest Redis command joined across TCP segments.
REDIS_COMMAND_MAX = 4096

# Largest AMQP method frame joined across TCP segments.
AMQP_FRAME_MAX = 16384

# A login form or JSON body can start in the TCP segment after the request
# headers. The request is joined with its body up to this size.
HTTP_BODY_MAX = 16384
HTTP_BODY_PENDING_MAX = 256

# Telnet servers on the device (ports 23 and 2323) send "login:" and
# "Password:" prompts that can be split across segments or mixed with option
# negotiation. Server output is kept per session up to this size.
TELNET_TEXT_MAX = 512
TELNET_SESSIONS_MAX = 256


def _http_headers_done(data: bytes) -> bool:
    """True once the header block of an HTTP request has its blank line."""
    return b"\r\n\r\n" in data or b"\n\n" in data


def _http_response_start(payload: bytes) -> bool:
    """True when a TCP payload begins an HTTP/1.0 or HTTP/1.1 response."""
    return payload.startswith((b"HTTP/1.0 ", b"HTTP/1.1 "))


def client_hello_length(payload: bytes) -> int | None:
    """Full length of the TLS record a payload starts, if it starts a ClientHello."""
    if len(payload) < 6 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return None
    return 5 + int.from_bytes(payload[3:5], "big")


class Collector:
    """Aggregates packets into flows and DNS answers."""

    def __init__(self, device_ips: Iterable[str] | None = None):
        self.device_ips = set(device_ips or [])
        self.flows: dict[tuple, Flow] = {}
        self.lan_flows: dict[tuple, Flow] = {}  # device <-> LAN peers
        self.dns: dict[str, set[str]] = {}  # ip -> names (from answers)
        self.queries: dict[str, set[str]] = {}  # client ip -> queried names
        self.macs: dict[str, str] = {}
        # IPv6: counted separately so we can answer "did media go over IPv6?".
        self.ipv6_flows: dict[tuple, Flow] = {}  # (src6, dst6, dport, proto) -> Flow
        self.v6_macs: dict[str, str] = {}        # ipv6 -> MAC (for device attribution)
        self.ndp = {"ns": 0, "na": 0, "rs": 0, "ra": 0, "redirect": 0}
        self.ndp_neighbors: dict[str, str] = {}  # ipv6 -> MAC learned from NS/NA
        # HTTP Server, SSDP, and RTSP auth facts from packets already captured.
        self.service_banners: dict[str, list[dict]] = {}
        # Packet counts, so an empty result can say why nothing was graded.
        self.packets_seen = 0
        self.packets_ipv4 = 0
        self.packets_ipv6 = 0
        self.local_sources: dict[str, int] = {}  # private IPv4 source -> packets
        self.hostnames: dict[str, str] = {}  # ip -> name learned from mDNS or DHCP
        self._mac_hostnames: dict[str, str] = {}  # mac -> name from DHCP, applied once the IP is known
        # mDNS service types a device advertises (_googlecast._tcp etc.), keyed by IPv4 or MAC.
        self.mdns_services: dict[str, set[str]] = {}
        self._mac_mdns_services: dict[str, set[str]] = {}
        # Observed LAN reconnaissance: ARP who-has targets and TCP SYN probes.
        self.arp_whohas: dict[str, set[str]] = {}  # device ip -> target IPs
        self.tcp_syns: dict[str, dict[str, set[int]]] = {}  # device ip -> {lan ip: ports}
        # ClientHellos split across TCP segments: (src, sport, dst, dport) -> [next seq, bytes, needed]
        self._tls_pending: dict[tuple, list] = {}
        # HTTP requests split across TCP segments: (src, sport, dst, dport) -> [next seq, bytes]
        self._http_pending: dict[tuple, list] = {}
        # DNS over TCP streams: (src, sport, dst, dport) -> [next seq, bytes, skip]
        self._dns_tcp: dict[tuple, list] = {}
        # MQTT CONNECT packets split across TCP segments: same key -> [next seq, bytes]
        self._mqtt_pending: dict[tuple, list] = {}
        # POST/PUT/PATCH requests whose body continues in later segments:
        # same key -> [next seq, bytes, body bytes expected or None]
        self._http_body_pending: dict[tuple, list] = {}
        # HTTP/1.x responses split across TCP segments: same key -> [next seq, bytes]
        self._http_resp_pending: dict[tuple, list] = {}
        # SIP requests over TCP split across segments: same key -> [next seq, bytes]
        self._sip_pending: dict[tuple, list] = {}
        # AMQP method frames split across TCP segments: same key -> [next seq, bytes]
        self._amqp_pending: dict[tuple, list] = {}
        # LDAP messages split across TCP segments: same key -> [next seq, bytes]
        self._ldap_pending: dict[tuple, list] = {}
        # PostgreSQL PasswordMessages split across TCP segments: same key -> [next seq, bytes]
        self._postgres_pending: dict[tuple, list] = {}
        # STOMP CONNECT/STOMP frames split across TCP segments: same key -> [next seq, bytes]
        self._stomp_pending: dict[tuple, list] = {}
        # NATS CONNECT frames split across TCP segments: same key -> [next seq, bytes]
        self._nats_pending: dict[tuple, list] = {}
        # XMPP SASL PLAIN stanzas split across TCP segments: same key -> [next seq, bytes]
        self._xmpp_pending: dict[tuple, list] = {}
        # IRC login commands split across TCP segments: same key -> [next seq, bytes]
        self._irc_pending: dict[tuple, list] = {}
        # NNTP AUTHINFO commands split across TCP segments: same key -> [next seq, bytes]
        self._nntp_pending: dict[tuple, list] = {}
        # FTP PASS commands split across TCP segments: same key -> [next seq, bytes]
        self._ftp_pending: dict[tuple, list] = {}
        # POP3 PASS commands split across TCP segments: same key -> [next seq, bytes]
        self._pop3_pending: dict[tuple, list] = {}
        # IMAP LOGIN commands split across TCP segments: same key -> [next seq, bytes]
        self._imap_pending: dict[tuple, list] = {}
        # SMTP AUTH commands split across TCP segments: same key -> [next seq, bytes]
        self._smtp_pending: dict[tuple, list] = {}
        # SOCKS5 RFC 1929 logins split across TCP segments: same key -> [next seq, bytes]
        self._socks5_pending: dict[tuple, list] = {}
        # Redis AUTH commands split across TCP segments: same key -> [next seq, bytes]
        self._redis_pending: dict[tuple, list] = {}
        # Output of the device's own Telnet server: (client, client port, device,
        # telnet port) -> [next seq or None, text so far]
        self._telnet_out: dict[tuple, list] = {}
        self._quic = InitialReader()
        self._defrag = Defragmenter()

    def _wanted(self, ip: str) -> bool:
        return (ip in self.device_ips) if self.device_ips else is_private(ip)

    def add(self, pkt) -> None:  # scapy packet
        import time as _time

        from scapy.layers.dns import DNS
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import Ether

        from .traffic import bucket_key

        self.packets_seen += 1
        # Fragments are held until the datagram is whole; later fragments carry
        # no TCP or UDP header and would otherwise be dropped.
        pkt = self._defrag.feed(pkt)
        if pkt is None:
            return
        if IPv6 in pkt:
            self.packets_ipv6 += 1
            self._add_v6(pkt)
            return
        self._learn_arp(pkt)
        if IP not in pkt:
            return
        ip = pkt[IP]
        self.packets_ipv4 += 1
        if is_private(ip.src) and not is_broadcast_or_multicast(ip.src):
            self.local_sources[ip.src] = self.local_sources.get(ip.src, 0) + 1
        if Ether in pkt and is_private(ip.src):
            # Only learn MAC from the packet source, never from Ethernet dst
            # (dst is often the gateway/our NIC and would mis-label the device).
            self.macs.setdefault(ip.src, pkt[Ether].src.lower())
            self._apply_mac_hostname(ip.src, pkt[Ether].src)
        if TCP in pkt and 53 in (int(pkt[TCP].sport), int(pkt[TCP].dport)):
            self._dns_over_tcp(pkt, ip)
        elif DNS in pkt:
            self._dns(pkt[DNS], ip)
            if self._is_mdns(pkt):
                self._learn_mdns_names(pkt[DNS], pkt)
        self._learn_dhcp(pkt)
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
        if l4 is None:
            return
        proto = "tcp" if TCP in pkt else "udp"
        ts = float(getattr(pkt, "time", None) or _time.time())
        b = bucket_key(ts)
        payload = bytes(l4.payload) if l4.payload else b""

        # Outbound from focused device
        if self._wanted(ip.src):
            if proto == "tcp":
                self._learn_tcp_syn(ip.src, ip.dst, int(l4.dport), pkt[TCP])
                if payload and int(l4.sport) in _TELNET_PORTS:
                    self._note_telnet_prompt(ip.dst, int(l4.dport), ip.src, int(l4.sport),
                                             int(l4.seq), payload)
            self._note_banner(ip.src, int(l4.sport), int(l4.dport), proto, payload)
            hello = None
            request = None
            mqtt = None
            binary = None
            if proto == "tcp" and payload:
                hello = self._join_client_hello(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                int(l4.seq), payload)
                request = self._join_http_request(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                  int(l4.seq), payload)
                request = self._join_http_body((ip.src, int(l4.sport), ip.dst, int(l4.dport)),
                                               int(l4.seq), payload, request) or request
                mqtt = self._join_mqtt_connect(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                               int(l4.seq), payload)
                request = self._join_sip_request(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                 int(l4.seq), payload) or request
                request = self._join_http_response(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                   int(l4.seq), payload) or request
                binary = self._join_amqp_frame(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                               int(l4.seq), payload)
                binary = binary or self._join_ldap_message(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_redis_command(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_postgres_password(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                                int(l4.seq), payload)
                binary = binary or self._join_stomp_frame(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                          int(l4.seq), payload)
                binary = binary or self._join_socks5_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                          int(l4.seq), payload)
                binary = binary or self._join_nats_connect(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                           int(l4.seq), payload)
                binary = binary or self._join_xmpp_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_irc_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                       int(l4.seq), payload)
                binary = binary or self._join_nntp_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_ftp_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                       int(l4.seq), payload)
                binary = binary or self._join_pop3_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_imap_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
                binary = binary or self._join_smtp_auth(ip.src, int(l4.sport), ip.dst, int(l4.dport),
                                                        int(l4.seq), payload)
            elif payload and payload[0] & 0x80 and not is_private(ip.dst):
                hello = self._quic.feed((ip.src, int(l4.sport), ip.dst, int(l4.dport)), payload)
            self._account(ip.src, ip.dst, l4.dport, proto, len(ip), b, payload, outbound=True,
                          tls_probe=True, hello=hello, request=request, mqtt=mqtt,
                          sport=int(l4.sport), binary=binary)
            # Both ends are being audited, as in analyze without --device and in auto.
            # The receiver also needs this packet. Reuse the sender's joined messages
            # so each TCP stream is reassembled only once.
            if (ip.dst != ip.src and self._wanted(ip.dst)
                    and not is_broadcast_or_multicast(ip.dst)):
                self._account(ip.dst, ip.src, int(l4.sport), proto, len(ip), b, payload,
                              outbound=False, tls_probe=False)
                if payload:
                    received = []
                    if proto == "tcp":
                        received = _cleartext_auth_kinds(payload, int(l4.dport), request, mqtt,
                                                         int(l4.sport), binary)
                    elif int(l4.dport) in _SNMP_PORTS:
                        community = parse_snmp_community(payload, int(l4.sport), int(l4.dport))
                        if community:
                            received = [community]
                    if received:
                        lan = is_private(ip.src) or is_broadcast_or_multicast(ip.src)
                        store = self.lan_flows if lan else self.flows
                        f = store[(ip.dst, ip.src, int(l4.sport), proto)]
                        if proto == "tcp":
                            f.plaintext_auth_in.update(received)
                        else:
                            f.plaintext_auth.update(received)
        # Inbound to focused device (bytes_in)
        elif self._wanted(ip.dst):
            self._account(ip.dst, ip.src, l4.sport if hasattr(l4, "sport") else l4.dport,
                          proto, len(ip), b, payload, outbound=False, tls_probe=False)
            if payload and proto == "udp" and int(l4.dport) in _SNMP_PORTS:
                # A query or set request sent to the device's SNMP agent carries
                # the community string in cleartext as well.
                community = parse_snmp_community(payload, int(l4.sport), int(l4.dport))
                if community:
                    peer = ip.src
                    lan = is_private(peer) or is_broadcast_or_multicast(peer)
                    store = self.lan_flows if lan else self.flows
                    key = (ip.dst, peer, int(l4.sport), proto)
                    if key in store:
                        store[key].plaintext_auth.add(community)
            if payload and proto == "tcp":
                self._note_inbound_auth(ip.dst, ip.src, int(l4.sport), int(l4.dport),
                                        int(l4.seq), payload)

    def _add_v6(self, pkt) -> None:
        """Account IPv6 unicast flows and ICMPv6 NDP (neighbor discovery) separately.

        IPv6 media between two Wi-Fi clients usually rides link-local (fe80::) addresses that
        never appear in an IPv4/ARP capture, which is a prime reason a phone<->device video
        stream can be invisible. We count these so the report can say so honestly."""
        import time as _time

        from scapy.layers.inet import TCP, UDP
        from scapy.layers.inet6 import (
            ICMPv6ND_NA,
            ICMPv6ND_NS,
            ICMPv6ND_RA,
            ICMPv6ND_Redirect,
            ICMPv6ND_RS,
            IPv6,
        )
        from scapy.layers.l2 import Ether

        from .traffic import bucket_key

        ip6 = pkt[IPv6]
        # mDNS is often sent only over IPv6 (ff02::fb), so read names and services here too.
        from scapy.layers.dns import DNS

        if DNS in pkt and self._is_mdns(pkt):
            self._learn_mdns_names(pkt[DNS], pkt)
        elif self._is_unicast_dns(pkt):
            # DNS sent to a resolver over IPv6 names the same hosts as over IPv4.
            if DNS in pkt:
                self._dns(pkt[DNS], ip6)
            elif TCP in pkt:
                self._dns_over_tcp(pkt, ip6)
        src, dst = ip6.src, ip6.dst
        if Ether in pkt:
            self.v6_macs.setdefault(src, pkt[Ether].src.lower())
        # NDP neighbour discovery (link-local control plane)
        if ICMPv6ND_NS in pkt:
            self.ndp["ns"] += 1
            tgt = getattr(pkt[ICMPv6ND_NS], "tgt", None)
            if tgt and Ether in pkt:
                self.ndp_neighbors.setdefault(tgt, pkt[Ether].src.lower())
        if ICMPv6ND_NA in pkt:
            self.ndp["na"] += 1
            tgt = getattr(pkt[ICMPv6ND_NA], "tgt", None)
            if tgt and Ether in pkt:
                self.ndp_neighbors.setdefault(tgt, pkt[Ether].src.lower())
        if ICMPv6ND_RS in pkt:
            self.ndp["rs"] += 1
        if ICMPv6ND_RA in pkt:
            self.ndp["ra"] += 1
        if ICMPv6ND_Redirect in pkt:
            self.ndp["redirect"] += 1
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
        if l4 is None:
            return
        proto = "tcp" if TCP in pkt else "udp"
        ts = float(getattr(pkt, "time", None) or _time.time())
        b = bucket_key(ts)
        nbytes = len(ip6)
        payload = bytes(l4.payload) if l4.payload else b""
        dport = int(getattr(l4, "dport", 0) or 0)
        sport = int(getattr(l4, "sport", 0) or 0)
        if proto == "tcp" and payload and sport in _TELNET_PORTS:
            self._note_telnet_prompt(dst, dport, src, sport, int(l4.seq), payload, ipv6=True)
        key = (src, dst, dport, proto)
        f = self.ipv6_flows.get(key) or Flow(src, dst, dport, proto, lan=True)
        self.ipv6_flows[key] = f
        f.packets += 1
        f.bytes += nbytes
        f.series[b] = f.series.get(b, 0) + nbytes
        # The source port tells which side opened the connection when the flow
        # is turned into a destination of the device (see analyze).
        f.__dict__.setdefault("sport", sport)
        if payload and len(f.payload_samples) < 4:
            f.payload_samples.append(payload[:512])
        self._inspect_v6(f, src, sport, dst, dport, proto, int(l4.seq) if proto == "tcp" else 0,
                         payload)

    def _inspect_v6(self, f, src, sport, dst, dport, proto, seq, payload) -> None:
        """Read the server name, Host header, ECH flag and TLS version of an IPv6 flow.

        Only the side that sends the ClientHello or the HTTP request is the
        client, so replies are not inspected. Split ClientHellos and requests
        are joined across TCP segments as they are over IPv4.
        """
        if not payload:
            return
        hello = None
        request = None
        binary = None
        if proto == "tcp":
            hello = self._join_client_hello(src, sport, dst, dport, seq, payload)
            request = self._join_http_request(src, sport, dst, dport, seq, payload)
            request = self._join_http_body((src, sport, dst, dport), seq, payload, request) or request
            mqtt = self._join_mqtt_connect(src, sport, dst, dport, seq, payload)
            request = self._join_sip_request(src, sport, dst, dport, seq, payload) or request
            request = self._join_http_response(src, sport, dst, dport, seq, payload) or request
            binary = self._join_amqp_frame(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_ldap_message(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_redis_command(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_postgres_password(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_stomp_frame(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_socks5_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_nats_connect(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_xmpp_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_irc_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_nntp_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_ftp_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_pop3_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_imap_auth(src, sport, dst, dport, seq, payload)
            binary = binary or self._join_smtp_auth(src, sport, dst, dport, seq, payload)
        elif payload[0] & 0x80:
            hello = self._quic.feed((src, sport, dst, dport), payload)
        fields = client_hello_fields(hello or payload) if proto == "tcp" or hello else None
        if fields:
            ver, sni = fields["version"], fields["sni"]
            if fields["ech"]:
                f.ech = True
                if sni:
                    f.ech_names.add(sni)
            if ver or sni:
                f.tls, f.tls_version, f.sni = True, ver or f.tls_version, sni or f.sni
                need = client_hello_length(payload)
                if ver and (hello is not None or (need is not None and need <= len(payload))):
                    f.tls_offers.add(ver)
                if sni:
                    f.names.add(sni)
        if proto == "tcp":
            host = parse_http_host(request or payload)
            if host is not None:
                f.plaintext_http, f.http_host = True, host or f.http_host
                if host:
                    f.names.add(host)
            f.plaintext_auth.update(_cleartext_auth_kinds(payload, dport, request, mqtt, sport, binary))
        if proto == "udp" and (dport == 443 or hello):
            f.tls = True
            f.tls_version = f.tls_version or "QUIC"
        if proto == "udp":
            community = parse_snmp_community(payload, sport, dport)
            if community:
                f.plaintext_auth.add(community)
            sip_auth = parse_sip_auth(payload)
            if sip_auth:
                f.plaintext_auth.add(sip_auth)

    def ipv6_summary(self, device_mac: str | None) -> dict:
        """Aggregate IPv6 flows, attributing to the focused device by MAC when known."""
        from .enrich import normalize_mac

        dmac = normalize_mac(device_mac)
        flows = list(self.ipv6_flows.values())
        if dmac:
            mine = [f for f in flows
                    if normalize_mac(self.v6_macs.get(f.src)) == dmac
                    or normalize_mac(self.v6_macs.get(f.dst)) == dmac]
            attributed = bool(mine)
        else:
            mine, attributed = flows, False
        total_bytes = sum(f.bytes for f in mine)
        link_local = sum(
            f.bytes for f in mine
            if f.src.lower().startswith("fe80") or f.dst.lower().startswith("fe80")
        )
        peers = sorted({f.dst for f in mine} | {f.src for f in mine})
        return {
            "flows": len(mine),
            "bytes": total_bytes,
            "link_local_bytes": link_local,
            "ndp": dict(self.ndp),
            "neighbors": len(self.ndp_neighbors),
            "peers": peers[:12],
            "attributed_by_mac": attributed,
            "any_ipv6_seen": bool(flows) or any(self.ndp.values()),
        }

    def _note_banner(self, device_ip: str, sport: int, dport: int, proto: str, payload: bytes) -> None:
        if not payload:
            return
        note = banner_from_payload(payload, sport, dport, proto)
        if note is None:
            return
        bucket = self.service_banners.setdefault(device_ip, [])
        if note not in bucket and len(bucket) < 8:
            bucket.append(note)

    def _join_client_hello(self, src: str, sport: int, dst: str, dport: int, seq: int,
                           payload: bytes) -> bytes | None:
        """Return a ClientHello once all its TCP segments are in, else None.

        Only in-order segments are joined; a retransmission or a gap drops the
        attempt, and what the first segment showed is kept.
        """
        key = (src, sport, dst, dport)
        pending = self._tls_pending.get(key)
        if pending is None:
            need = client_hello_length(payload)
            if need is None or need <= len(payload) or need > TLS_HELLO_MAX:
                return None
            if len(self._tls_pending) >= TLS_PENDING_MAX:
                self._tls_pending.pop(next(iter(self._tls_pending)))
            self._tls_pending[key] = [(seq + len(payload)) & 0xFFFFFFFF, payload, need]
            return None
        next_seq, data, need = pending
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead:
            if ahead < 0x80000000:  # a gap: a segment is missing from the capture
                del self._tls_pending[key]
            return None  # otherwise a resend of data already joined
        data += payload
        if len(data) < need:
            pending[0], pending[1] = (seq + len(payload)) & 0xFFFFFFFF, data
            return None
        del self._tls_pending[key]
        return data[:need]

    def _join_mqtt_connect(self, src: str, sport: int, dst: str, dport: int, seq: int,
                           payload: bytes) -> bytes | None:
        """Return an MQTT CONNECT once its header through Connect Flags is complete.

        Only connections whose first segment starts an MQTT CONNECT that is cut
        off before the Connect Flags byte are tracked. In-order segments are
        joined; a retransmission is ignored and a gap drops the attempt.
        """
        key = (src, sport, dst, dport)
        pending = self._mqtt_pending.get(key)
        if pending is None:
            end = mqtt_connect_header_end(payload)
            if end is None or end <= len(payload):
                return None
            if len(self._mqtt_pending) >= MQTT_PENDING_MAX:
                self._mqtt_pending.pop(next(iter(self._mqtt_pending)))
            self._mqtt_pending[key] = [(seq + len(payload)) & 0xFFFFFFFF, payload]
            return None
        next_seq, data = pending
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead:
            if ahead < 0x80000000:  # a gap: a segment is missing from the capture
                del self._mqtt_pending[key]
            return None  # otherwise a resend of data already joined
        data += payload
        end = mqtt_connect_header_end(data)
        if end is not None and end > len(data) and len(data) < MQTT_CONNECT_HEAD_MAX:
            pending[0], pending[1] = (seq + len(payload)) & 0xFFFFFFFF, data
            return None
        del self._mqtt_pending[key]
        return data

    def _join_split(self, pending: dict, key: tuple, seq: int, payload: bytes,
                    starts, done, limit: int) -> bytes | None:
        """Join in-order TCP segments of one message until ``done`` is true.

        Returns the joined bytes once complete (or ``limit`` is reached), else
        None. Only messages whose first segment ``starts`` one and is not yet
        ``done`` are tracked. A retransmission is ignored and a gap drops the
        attempt.
        """
        state = pending.get(key)
        if state is None:
            if not starts(payload) or done(payload):
                return None
            if len(pending) >= STREAM_PENDING_MAX:
                pending.pop(next(iter(pending)))
            pending[key] = [(seq + len(payload)) & 0xFFFFFFFF, payload]
            return None
        next_seq, data = state
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead:
            if ahead < 0x80000000:  # a gap: a segment is missing from the capture
                del pending[key]
            return None  # otherwise a resend of data already joined
        data += payload
        if not done(data) and len(data) < limit:
            state[0], state[1] = (seq + len(payload)) & 0xFFFFFFFF, data
            return None
        del pending[key]
        return data

    def _join_sip_request(self, src: str, sport: int, dst: str, dport: int, seq: int,
                          payload: bytes) -> bytes | None:
        """Return a SIP request sent over TCP once its header block is complete."""
        return self._join_split(self._sip_pending, (src, sport, dst, dport), seq, payload,
                                _sip_tcp_request_start, _sip_tcp_request_done, HTTP_HEAD_MAX)

    def _join_http_response(self, src: str, sport: int, dst: str, dport: int, seq: int,
                            payload: bytes) -> bytes | None:
        """Return an HTTP/1.x response once its header block is complete."""
        return self._join_split(self._http_resp_pending, (src, sport, dst, dport), seq, payload,
                                _http_response_start, _http_headers_done, HTTP_HEAD_MAX)

    def _join_amqp_frame(self, src: str, sport: int, dst: str, dport: int, seq: int,
                         payload: bytes) -> bytes | None:
        """Return an AMQP method frame sent to port 5672 once it is whole."""
        if dport not in _AMQP_PORTS:
            return None
        return self._join_split(self._amqp_pending, (src, sport, dst, dport), seq, payload,
                                _amqp_frame_start, _amqp_frame_done, AMQP_FRAME_MAX + 16)

    def _join_ldap_message(self, src: str, sport: int, dst: str, dport: int, seq: int,
                           payload: bytes) -> bytes | None:
        """Return an LDAP message sent to port 389 once it is whole."""
        if dport not in _LDAP_PORTS:
            return None
        return self._join_split(self._ldap_pending, (src, sport, dst, dport), seq, payload,
                                _ldap_message_start, _ldap_message_done, LDAP_MESSAGE_MAX + 8)

    def _join_redis_command(self, src: str, sport: int, dst: str, dport: int, seq: int,
                            payload: bytes) -> bytes | None:
        """Return a Redis command sent to port 6379 once it can be checked for AUTH."""
        if dport not in _REDIS_PORTS:
            return None
        return self._join_split(self._redis_pending, (src, sport, dst, dport), seq, payload,
                                _redis_command_start, _redis_command_done, REDIS_COMMAND_MAX)

    def _join_postgres_password(self, src: str, sport: int, dst: str, dport: int, seq: int,
                                payload: bytes) -> bytes | None:
        """Return a PostgreSQL PasswordMessage sent to port 5432 once it is whole."""
        if dport not in _POSTGRES_PORTS:
            return None
        return self._join_split(self._postgres_pending, (src, sport, dst, dport), seq, payload,
                                _postgres_password_start, _postgres_password_done, POSTGRES_PASSWORD_MAX + 1)

    def _join_stomp_frame(self, src: str, sport: int, dst: str, dport: int, seq: int,
                          payload: bytes) -> bytes | None:
        """Return a STOMP CONNECT/STOMP frame sent to port 61613 once headers end."""
        if dport not in _STOMP_PORTS:
            return None
        return self._join_split(self._stomp_pending, (src, sport, dst, dport), seq, payload,
                                _stomp_frame_start, _stomp_frame_done, STOMP_FRAME_MAX)

    def _join_nats_connect(self, src: str, sport: int, dst: str, dport: int, seq: int,
                           payload: bytes) -> bytes | None:
        """Return a NATS CONNECT line sent to port 4222 once the line ends."""
        if dport not in _NATS_PORTS:
            return None
        return self._join_split(self._nats_pending, (src, sport, dst, dport), seq, payload,
                                _nats_connect_start, _nats_connect_done, NATS_CONNECT_MAX)

    def _join_xmpp_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                        payload: bytes) -> bytes | None:
        """Return an XMPP <auth> stanza sent to port 5222 once </auth> arrives."""
        if dport not in _XMPP_PORTS:
            return None
        return self._join_split(self._xmpp_pending, (src, sport, dst, dport), seq, payload,
                                _xmpp_auth_start, _xmpp_auth_done, XMPP_AUTH_MAX)

    def _join_irc_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                       payload: bytes) -> bytes | None:
        """Return an IRC login command sent to port 6667 once the line ends."""
        if dport not in _IRC_PORTS:
            return None
        return self._join_split(self._irc_pending, (src, sport, dst, dport), seq, payload,
                                _irc_auth_start, _irc_auth_done, IRC_LINE_MAX)

    def _join_nntp_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                        payload: bytes) -> bytes | None:
        """Return an NNTP AUTHINFO command sent to port 119 once the line ends."""
        if dport not in _NNTP_PORTS:
            return None
        return self._join_split(self._nntp_pending, (src, sport, dst, dport), seq, payload,
                                _nntp_auth_start, _nntp_auth_done, NNTP_LINE_MAX)

    def _join_ftp_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                       payload: bytes) -> bytes | None:
        """Return an FTP PASS command sent to port 21 or 2121 once the line ends."""
        if dport not in _FTP_PORTS:
            return None
        return self._join_split(self._ftp_pending, (src, sport, dst, dport), seq, payload,
                                _ftp_auth_start, _ftp_auth_done, FTP_LINE_MAX)

    def _join_pop3_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                        payload: bytes) -> bytes | None:
        """Return a POP3 PASS command sent to port 110 once the line ends."""
        if dport not in _POP3_PORTS:
            return None
        return self._join_split(self._pop3_pending, (src, sport, dst, dport), seq, payload,
                                _pop3_auth_start, _pop3_auth_done, POP3_LINE_MAX)

    def _join_imap_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                        payload: bytes) -> bytes | None:
        """Return an IMAP login command sent to port 143 once the line ends."""
        if dport not in _IMAP_PORTS:
            return None
        return self._join_split(self._imap_pending, (src, sport, dst, dport), seq, payload,
                                _imap_auth_start, _imap_auth_done, IMAP_LINE_MAX)

    def _join_smtp_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                        payload: bytes) -> bytes | None:
        """Return an SMTP AUTH command sent to port 25, 587 or 2525 once the line ends."""
        if dport not in _SMTP_PORTS:
            return None
        return self._join_split(self._smtp_pending, (src, sport, dst, dport), seq, payload,
                                _smtp_auth_start, _smtp_auth_done, SMTP_LINE_MAX)

    def _join_socks5_auth(self, src: str, sport: int, dst: str, dport: int, seq: int,
                          payload: bytes) -> bytes | None:
        """Return a SOCKS5 RFC 1929 login sent to port 1080 once it is whole."""
        if dport not in _SOCKS5_PORTS:
            return None
        joined = self._join_split(self._socks5_pending, (src, sport, dst, dport), seq, payload,
                                  _socks5_auth_start, _socks5_auth_done, SOCKS5_AUTH_MAX)
        if joined is None:
            return None
        # Later bytes of the same segment (such as the SOCKS5 request) are not
        # part of the login message, which must match its declared size exactly.
        size = _socks5_auth_size(joined)
        if size is not None and len(joined) > size:
            return joined[:size]
        return joined

    def _join_http_body(self, key: tuple, seq: int, payload: bytes,
                        request: bytes | None) -> bytes | None:
        """Track a POST/PUT/PATCH request whose body is not fully in yet.

        Returns the request joined with later body segments once the body is
        complete (by Content-Length) or the size limit is reached, else None.
        Only in-order segments are joined; a gap drops the attempt.
        """
        pending = self._http_body_pending.get(key)
        if pending is None:
            data = request or payload
            if not data.startswith(_BODY_METHODS) or _request_headers(data) is None:
                return None
            expected = http_body_expected(data)
            body = _request_headers(data)[2]
            chunked = b"chunked" in data[:len(data) - len(body)].lower()
            if expected is not None and len(body) >= expected:
                return None
            if expected is None and not chunked:
                return None
            if expected == 0:
                return None
            if len(self._http_body_pending) >= HTTP_BODY_PENDING_MAX:
                self._http_body_pending.pop(next(iter(self._http_body_pending)))
            self._http_body_pending[key] = [(seq + len(payload)) & 0xFFFFFFFF, data, expected]
            return None
        next_seq, data, expected = pending
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead:
            if ahead < 0x80000000:
                del self._http_body_pending[key]
            return None
        data = data + payload
        body = _request_headers(data)[2]
        done = (expected is not None and len(body) >= expected) or len(data) >= HTTP_BODY_MAX
        if not done and expected is None and payload.rstrip().endswith(b"0"):
            done = body.replace(b"\r\n", b"\n").rstrip().endswith(b"\n0")
        if not done:
            pending[0], pending[1] = (seq + len(payload)) & 0xFFFFFFFF, data
            return None
        del self._http_body_pending[key]
        return data

    def _note_telnet_prompt(self, client: str, cport: int, device: str, tport: int,
                            seq: int, payload: bytes, ipv6: bool = False) -> None:
        """Record login or password prompts the device's Telnet server sends.

        The prompt shows that the device asks for a login over Telnet, which
        sends whatever is typed in cleartext. It is recorded on the flow of
        data sent to the client, keyed by the client's port.
        """
        key = (client, cport, device, tport)
        state = self._telnet_out.get(key)
        if state is None:
            if len(self._telnet_out) >= TELNET_SESSIONS_MAX:
                self._telnet_out.pop(next(iter(self._telnet_out)))
            state = [None, b""]
            self._telnet_out[key] = state
        next_seq, text = state
        if next_seq is not None:
            ahead = (seq - next_seq) & 0xFFFFFFFF
            if ahead == 0:
                pass
            elif ahead < 0x80000000:
                text = b""  # gap: start again from this segment
            else:
                return  # retransmission of output already read
        text = (text + strip_telnet_commands(payload))[-TELNET_TEXT_MAX:]
        state[0], state[1] = (seq + len(payload)) & 0xFFFFFFFF, text
        kind = parse_telnet_prompt(text)
        if not kind:
            return
        key = (device, client, cport, "tcp")
        if ipv6:
            store, lan = self.ipv6_flows, True
        else:
            lan = is_private(client) or is_broadcast_or_multicast(client)
            store = self.lan_flows if lan else self.flows
        f = store.get(key) or Flow(device, client, cport, "tcp", lan=lan)
        store[key] = f
        f.plaintext_auth.add(kind)

    def _note_inbound_auth(self, device: str, peer: str, peer_port: int, device_port: int,
                           seq: int, payload: bytes) -> None:
        """Record credential kinds a peer sent in the clear to the device.

        A phone or PC that logs in to the device's own web page, RTSP stream,
        FTP server or MQTT broker sends the login over the same network, so it
        is readable there too. Requests split over TCP segments are joined as
        they are for traffic the device sends. The kinds are kept apart from
        the credentials the device itself sends. Only labels are stored.
        """
        request = self._join_http_request(peer, peer_port, device, device_port, seq, payload)
        request = self._join_http_body((peer, peer_port, device, device_port), seq, payload,
                                       request) or request
        mqtt = self._join_mqtt_connect(peer, peer_port, device, device_port, seq, payload)
        request = self._join_sip_request(peer, peer_port, device, device_port, seq, payload) or request
        request = self._join_http_response(peer, peer_port, device, device_port, seq, payload) or request
        binary = self._join_amqp_frame(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_ldap_message(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_redis_command(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_postgres_password(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_stomp_frame(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_socks5_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_nats_connect(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_xmpp_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_irc_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_nntp_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_ftp_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_pop3_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_imap_auth(peer, peer_port, device, device_port, seq, payload)
        binary = binary or self._join_smtp_auth(peer, peer_port, device, device_port, seq, payload)
        kinds = _cleartext_auth_kinds(payload, device_port, request, mqtt, peer_port, binary)
        if not kinds:
            return
        lan = is_private(peer) or is_broadcast_or_multicast(peer)
        store = self.lan_flows if lan else self.flows
        key = (device, peer, peer_port, "tcp")
        f = store.get(key) or Flow(device, peer, peer_port, "tcp", lan=lan)
        store[key] = f
        f.plaintext_auth_in.update(kinds)

    def _join_http_request(self, src: str, sport: int, dst: str, dport: int, seq: int,
                           payload: bytes) -> bytes | None:
        """Return a plaintext HTTP request once its header block is complete, else None.

        Only requests whose first segment does not already contain the end of
        the headers are tracked. In-order segments are joined; a retransmission
        is ignored and a gap drops the attempt.
        """
        key = (src, sport, dst, dport)
        pending = self._http_pending.get(key)
        if pending is None:
            if not payload.startswith(REQUEST_METHODS) or _http_headers_done(payload):
                return None
            if len(self._http_pending) >= HTTP_PENDING_MAX:
                self._http_pending.pop(next(iter(self._http_pending)))
            self._http_pending[key] = [(seq + len(payload)) & 0xFFFFFFFF, payload]
            return None
        next_seq, data = pending
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead:
            if ahead < 0x80000000:  # a gap: a segment is missing from the capture
                del self._http_pending[key]
            return None  # otherwise a resend of data already joined
        data += payload
        if not _http_headers_done(data) and len(data) < HTTP_HEAD_MAX:
            pending[0], pending[1] = (seq + len(payload)) & 0xFFFFFFFF, data
            return None
        del self._http_pending[key]
        return data

    def _account(self, device_ip, peer_ip, port, proto, nbytes, bucket, payload, *,
                 outbound: bool, tls_probe: bool, hello: bytes | None = None,
                 request: bytes | None = None, mqtt: bytes | None = None,
                 sport: int = 0, binary: bytes | None = None) -> None:
        from .models import Flow

        broadcast = is_broadcast_or_multicast(peer_ip)
        lan = is_private(peer_ip) or broadcast
        if lan:
            store = self.lan_flows
        else:
            store = self.flows
        # For inbound, key by peer as "dst" from device POV still
        key = (device_ip, peer_ip, port, proto)
        f = store.get(key) or Flow(device_ip, peer_ip, port, proto, lan=lan)
        store[key] = f
        if outbound:
            f.packets += 1
            f.bytes += nbytes
            f.series[bucket] = f.series.get(bucket, 0) + nbytes
        else:
            f.packets_in += 1
            f.bytes_in += nbytes
            f.__dict__.setdefault("series_in", {})
            f.__dict__["series_in"][bucket] = f.__dict__["series_in"].get(bucket, 0) + nbytes
        if payload and len(f.payload_samples) < 8 and outbound:
            f.payload_samples.append(payload[:512])
        if payload and proto == "udp" and len(f.udp_header_samples) < 40:
            f.udp_header_samples.append(payload[:16])
        if payload and tls_probe and outbound and not lan:
            fields = client_hello_fields(hello or payload) or {"version": None, "sni": None, "ech": False}
            ver, sni = fields["version"], fields["sni"]
            if fields["ech"]:
                # The name in this hello may be the provider's public name, not the
                # server the device is really talking to.
                f.ech = True
                if sni:
                    f.ech_names.add(sni)
            if ver or sni:
                f.tls, f.tls_version, f.sni = True, ver or f.tls_version, sni or f.sni
                # Only a whole hello says what the client offers at most; the first
                # segment of a split one may lack the supported_versions list.
                need = client_hello_length(payload)
                if ver and (hello is not None or (need is not None and need <= len(payload))):
                    f.tls_offers.add(ver)
                if sni:
                    f.names.add(sni)
            host = parse_http_host(request or payload)
            if host is not None:
                f.plaintext_http, f.http_host = True, host or f.http_host
                if host:
                    f.names.add(host)
            if proto == "tcp":
                f.plaintext_auth.update(_cleartext_auth_kinds(payload, port, request, mqtt, binary=binary))
            if proto == "udp" and (port == 443 or hello):
                f.tls = True
                f.tls_version = f.tls_version or "QUIC"
            if proto == "udp":
                community = parse_snmp_community(payload, sport, port)
                if community:
                    f.plaintext_auth.add(community)
                sip_auth = parse_sip_auth(payload)
                if sip_auth:
                    f.plaintext_auth.add(sip_auth)
        elif payload and tls_probe and outbound and lan and proto == "udp":
            community = parse_snmp_community(payload, sport, port)
            if community:
                f.plaintext_auth.add(community)
            sip_auth = parse_sip_auth(payload)
            if sip_auth:
                f.plaintext_auth.add(sip_auth)
        elif payload and tls_probe and outbound and lan and proto == "tcp":
            # Credentials sent in the clear to a hub, broker or camera on the
            # home network are readable by anyone on that network too.
            f.plaintext_auth.update(_cleartext_auth_kinds(payload, port, request, mqtt, binary=binary))

    def _dns(self, dns, ip) -> None:
        if dns.qr == 0 and dns.qd:
            # A question cut short (by the capture snap length, or junk sent to
            # port 53) comes out of Scapy as Raw without a qname. It used to stop
            # the whole audit with an AttributeError.
            qname = getattr(dns.qd[0], "qname", None)
            if qname is None:
                return
            name = _dns_name(qname)
            if name:
                self.queries.setdefault(ip.src, set()).add(name)
        elif dns.qr == 1 and dns.an:
            if isinstance(dns.an, list):  # Scapy 2.6+
                records = list(dns.an)
            else:
                records = []
                for i in range(dns.ancount or 0):
                    try:
                        records.append(dns.an[i])
                    except IndexError:
                        break
            # CNAME target -> names that point at it, so an address reached through a
            # CDN alias is also labelled with the name the device actually asked for.
            alias_of: dict[str, set[str]] = {}
            for rr in records:
                if getattr(rr, "type", None) == 5:
                    target = _dns_name(rr.rdata)
                    if target:
                        alias_of.setdefault(target, set()).add(_dns_name(rr.rrname))
            from .enrich import canon_ip

            for rr in records:
                rtype = getattr(rr, "type", None)
                if rtype in (1, 28):
                    rdata = getattr(rr, "rdata", None)
                    if rdata is None:
                        continue
                    names = _cname_chain(_dns_name(rr.rrname), alias_of)
                    self.dns.setdefault(canon_ip(str(rdata)), set()).update(n for n in names if n)
                elif rtype in (64, 65):
                    ips = _svcb_hint_ips(rr)
                    if ips:
                        names = _cname_chain(_dns_name(rr.rrname), alias_of)
                        clean = {n for n in names if n}
                        for hint_ip in ips:
                            self.dns.setdefault(canon_ip(hint_ip), set()).update(clean)


    def _dns_over_tcp(self, pkt, ip) -> None:
        """Read DNS messages carried over TCP, joining them across segments.

        Scapy only dissects a TCP DNS message that starts at the beginning of a
        segment and is complete in it, so a message split over segments, or the
        second message in a segment, was lost. Each connection direction is
        tracked as a byte stream; only in-order data is joined, and after a gap
        the rest of that stream is skipped because message boundaries are lost.
        """
        from scapy.layers.dns import DNS
        from scapy.layers.inet import TCP

        tcp = pkt[TCP]
        sport, dport = int(tcp.sport), int(tcp.dport)
        if 53 not in (sport, dport):
            return
        key = (ip.src, sport, ip.dst, dport)
        payload = bytes(tcp.payload) if tcp.payload else b""
        closing = bool(int(tcp.flags) & 0x05)  # FIN or RST
        state = self._dns_tcp.get(key)
        if not payload:
            if closing and state is not None:
                del self._dns_tcp[key]
            return
        seq = int(tcp.seq)
        if state is None:
            # [next seq, buffered bytes, broken]
            state = [seq, b"", False]
            if len(self._dns_tcp) >= DNS_TCP_PENDING_MAX:
                self._dns_tcp.pop(next(iter(self._dns_tcp)))
            self._dns_tcp[key] = state
        next_seq, data, broken = state
        if broken:
            return
        ahead = (seq - next_seq) & 0xFFFFFFFF
        if ahead == 0:
            fresh = payload
        elif ahead >= 0x80000000:  # starts before next_seq: a resend
            overlap = (-ahead) & 0xFFFFFFFF
            if overlap >= len(payload):
                return
            fresh = payload[overlap:]
        else:  # a gap: a segment is missing, message boundaries are unknown
            state[1], state[2] = b"", True
            return
        state[0] = (next_seq + len(fresh)) & 0xFFFFFFFF
        data += fresh
        parsed = 0
        while len(data) >= 2 and parsed < DNS_TCP_MESSAGES_MAX:
            size = int.from_bytes(data[:2], "big")
            if len(data) < 2 + size:
                break
            msg, data = data[2:2 + size], data[2 + size:]
            parsed += 1
            if size < 12:  # shorter than a DNS header
                continue
            try:
                dns = DNS(msg)
            except Exception:  # noqa: BLE001  malformed message
                continue
            if dns.qd or dns.an:
                self._dns(dns, ip)
        state[1] = data
        if closing:
            del self._dns_tcp[key]

    def _learn_arp(self, pkt) -> None:
        """Record ARP who-has requests sent by a device on the LAN."""
        from scapy.layers.l2 import ARP, Ether

        if ARP not in pkt:
            return
        arp = pkt[ARP]
        if int(arp.op) != 1:
            return
        src = str(arp.psrc or "")
        dst = str(arp.pdst or "")
        if src in ("", "0.0.0.0", "255.255.255.255"):
            mac = ""
            if Ether in pkt:
                mac = pkt[Ether].src.lower()
            elif arp.hwsrc:
                mac = str(arp.hwsrc).lower()
            src = next((ip for ip, m in self.macs.items() if m == mac), "")
            if not src:
                return
        if not self._wanted(src):
            return
        if not dst or dst == src or is_broadcast_or_multicast(dst) or not is_private(dst):
            return
        from .enrich import is_cgnat, is_special_use
        if is_special_use(dst) or is_cgnat(dst):
            return
        self.arp_whohas.setdefault(src, set()).add(dst)
        if Ether in pkt and is_private(src):
            self.macs.setdefault(src, pkt[Ether].src.lower())

    def _learn_tcp_syn(self, src: str, dst: str, dport: int, tcp) -> None:
        """Record a SYN (not SYN-ACK) from a device to a LAN neighbour."""
        try:
            flags = int(tcp.flags)
        except (TypeError, ValueError):
            return
        if not (flags & 0x02) or (flags & 0x10):
            return
        if not dst or dst == src or is_broadcast_or_multicast(dst) or not is_private(dst):
            return
        from .enrich import is_cgnat, is_special_use
        if is_special_use(dst) or is_cgnat(dst):
            return
        self.tcp_syns.setdefault(src, {}).setdefault(dst, set()).add(int(dport))

    def hostname_for(self, ip: str, mac: str | None = None) -> str | None:
        """Return a hostname learned from the capture, or None."""
        if ip in self.hostnames:
            return self.hostnames[ip]
        from .enrich import normalize_mac

        key = normalize_mac(mac) or (mac.lower() if mac else None) or normalize_mac(self.macs.get(ip))
        if key:
            return self._mac_hostnames.get(key)
        return None

    def _apply_mac_hostname(self, ip: str, mac: str | None) -> None:
        from .enrich import normalize_mac

        key = normalize_mac(mac)
        if not key or ip in self.hostnames:
            return
        name = self._mac_hostnames.get(key)
        if name:
            self.hostnames[ip] = name

    def _record_hostname(self, ip: str | None, name: str | None) -> None:
        if not ip or not name:
            return
        try:
            from ipaddress import ip_address

            addr = ip_address(ip)
        except ValueError:
            return
        if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
            return
        if not (addr.is_private or addr.is_link_local):
            return
        if ip not in self.hostnames or _better_hostname(name, self.hostnames[ip]):
            self.hostnames[ip] = name

    def _learn_mdns_names(self, dns, pkt=None) -> None:
        """A and AAAA records in mDNS advertise a device name for a local address.

        PTR and SRV records name the services the device offers (_googlecast._tcp,
        _hap._tcp and so on), which help guess the device type.
        """
        sender_mac = None
        if pkt is not None and pkt.haslayer("Ether"):
            sender_mac = str(pkt["Ether"].src).lower()
        for rr in _dns_sections(dns):
            rtype = getattr(rr, "type", None)
            if rtype in (12, 33):
                svc = _mdns_service_type(_dns_name(rr.rrname))
                if svc:
                    self._record_mdns_service(svc, sender_mac)
                if rtype == 12:
                    svc = _mdns_service_type(_dns_name(getattr(rr, "rdata", "")))
                    if svc:
                        self._record_mdns_service(svc, sender_mac)
                continue
            if rtype not in (1, 28):
                continue
            name = _device_hostname(_dns_name(rr.rrname))
            ip = str(getattr(rr, "rdata", "") or "")
            if name and ip:
                self._record_hostname(ip, name)
            # An AAAA record names a link-local IPv6 address, so tie the name to the
            # sender's MAC and apply it once the device's IPv4 address is known.
            if name and sender_mac:
                from .enrich import normalize_mac

                key = normalize_mac(sender_mac)
                if key and (key not in self._mac_hostnames or _better_hostname(name, self._mac_hostnames[key])):
                    self._mac_hostnames[key] = name

    @staticmethod
    def _is_unicast_dns(pkt) -> bool:
        """True for DNS on port 53 over UDP or TCP."""
        from scapy.layers.inet import TCP, UDP

        l4 = pkt[UDP] if UDP in pkt else pkt[TCP] if TCP in pkt else None
        return l4 is not None and 53 in (int(l4.sport), int(l4.dport))

    @staticmethod
    def _is_mdns(pkt) -> bool:
        """True for multicast DNS on UDP 5353, not for unicast DNS or LLMNR replies."""
        from scapy.layers.inet import UDP

        return UDP in pkt and 5353 in (int(pkt[UDP].sport), int(pkt[UDP].dport))

    def _record_mdns_service(self, svc: str, mac: str | None) -> None:
        if not mac:
            return
        from .enrich import normalize_mac

        key = normalize_mac(mac)
        if key:
            self._mac_mdns_services.setdefault(key, set()).add(svc)

    def mdns_services_for(self, ip: str, mac: str | None = None) -> list[str]:
        """mDNS service types advertised by the device, attributed by MAC."""
        from .enrich import normalize_mac

        out = set(self.mdns_services.get(ip, ()))
        key = normalize_mac(mac) or normalize_mac(self.macs.get(ip))
        if key:
            out |= self._mac_mdns_services.get(key, set())
        return sorted(out)

    def _learn_dhcp(self, pkt) -> None:
        """DHCP hostname (option 12) on a request or ACK, keyed by leased IP or MAC."""
        from scapy.layers.dhcp import BOOTP, DHCP
        from scapy.layers.l2 import Ether

        if DHCP not in pkt:
            return
        name = None
        for item in pkt[DHCP].options or []:
            if isinstance(item, tuple) and item and item[0] == "hostname" and item[1]:
                raw = item[1]
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8", "replace")
                name = _device_hostname(str(raw).strip().rstrip("."))
                break
        if not name:
            return
        yiaddr = ""
        chaddr = b""
        if BOOTP in pkt:
            yiaddr = str(getattr(pkt[BOOTP], "yiaddr", "") or "")
            chaddr = bytes(getattr(pkt[BOOTP], "chaddr", b"") or b"")
        if yiaddr:
            self._record_hostname(yiaddr, name)
        src = ""
        if pkt.haslayer("IP"):
            src = str(pkt["IP"].src)
            self._record_hostname(src, name)
        mac = None
        if chaddr and any(chaddr):
            mac = ":".join(f"{b:02x}" for b in chaddr[:6])
        elif Ether in pkt:
            mac = pkt[Ether].src
        if mac:
            from .enrich import normalize_mac

            key = normalize_mac(mac)
            if key and (key not in self._mac_hostnames or _better_hostname(name, self._mac_hostnames[key])):
                self._mac_hostnames[key] = name
            if src:
                self._apply_mac_hostname(src, mac)


def _svcb_hint_ips(rr) -> list[str]:
    """IPv4 and IPv6 hint addresses from a DNS SVCB (64) or HTTPS (65) record."""
    out: list[str] = []
    params = getattr(rr, "svc_params", None)
    if params is not None:
        for p in params:
            if getattr(p, "key", None) not in (4, 6):
                continue
            val = getattr(p, "value", None)
            if isinstance(val, (list, tuple)):
                for item in val:
                    try:
                        out.append(str(ipaddress.ip_address(str(item))))
                    except ValueError:
                        continue
        return out
    raw = getattr(rr, "rdata", None)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 3:
        return out
    # RFC 9460 wire format: 2-byte priority, uncompressed target name, then TLV params.
    if int.from_bytes(raw[:2], "big") == 0:
        return out  # AliasMode carries no SvcParams
    pos = 2
    while pos < len(raw):
        llen = raw[pos]
        pos += 1
        if llen == 0:
            break
        if llen & 0xC0 or pos + llen > len(raw):
            return out
        pos += llen
    while pos + 4 <= len(raw):
        key = int.from_bytes(raw[pos:pos + 2], "big")
        vlen = int.from_bytes(raw[pos + 2:pos + 4], "big")
        pos += 4
        if pos + vlen > len(raw):
            break
        val = raw[pos:pos + vlen]
        pos += vlen
        if key == 4 and vlen % 4 == 0:
            for i in range(0, vlen, 4):
                out.append(str(ipaddress.IPv4Address(val[i:i + 4])))
        elif key == 6 and vlen % 16 == 0:
            for i in range(0, vlen, 16):
                out.append(str(ipaddress.IPv6Address(val[i:i + 16])))
    return out


def _dns_name(value) -> str:
    if isinstance(value, bytes):
        value = value.decode(errors="replace")
    return str(value or "").rstrip(".").lower()


def _cname_chain(name: str, alias_of: dict[str, set[str]]) -> set[str]:
    """Return name plus every name that reaches it through CNAME records in one answer."""
    seen = {name}
    todo = [name]
    while todo and len(seen) < 32:
        for src in alias_of.get(todo.pop(), ()):
            if src not in seen:
                seen.add(src)
                todo.append(src)
    return seen


def live(iface: str | None, seconds: int, collector: Collector,
         bpf_filter: str | None = None, progress_every: int = 10) -> Collector:
    """Sniff on iface for `seconds`. Prints a live counter every `progress_every` seconds.
    If 0 packets from the focused device after 60s, prints a clear hint."""
    import sys
    import time

    from scapy.all import sniff

    from .arp import _quiet_scapy

    _quiet_scapy()
    started = time.time()
    last_report = started
    warned_empty = False
    focused = set(collector.device_ips)

    def _count_from_device() -> tuple[int, int]:
        pkts = bytes_ = 0
        for f in collector.flows.values():
            if not focused or f.src in focused:
                pkts += f.packets
                bytes_ += f.bytes
        return pkts, bytes_

    def on_packet(pkt):
        nonlocal last_report, warned_empty
        collector.add(pkt)
        now = time.time()
        if now - last_report >= progress_every:
            pkts, nbytes = _count_from_device()
            who = (", ".join(sorted(focused)) if focused else "LAN")
            print(f"  … packets seen from {who}: {pkts}, bytes: {nbytes}", file=sys.stderr, flush=True)
            last_report = now
            if not warned_empty and now - started >= 60 and pkts == 0:
                warned_empty = True
                print(
                    "WARNING: 0 packets from the device after 60s. Check: same 2.4GHz Wi-Fi, "
                    "no client isolation, IP forwarding on, and that ARP spoof is targeting "
                    "the right MAC. Ctrl+C to abort.",
                    file=sys.stderr, flush=True,
                )

    kwargs = dict(prn=on_packet, store=False, timeout=seconds)
    if iface:
        kwargs["iface"] = iface
    if bpf_filter:
        kwargs["filter"] = bpf_filter
    print(f"Sniffing on {iface or 'default'} filter={bpf_filter!r} for {seconds}s "
          f"(Ctrl+C to stop)…", file=sys.stderr, flush=True)
    sniff(**kwargs)
    pkts, nbytes = _count_from_device()
    print(f"Capture done: {pkts} packets / {nbytes} bytes from device.", file=sys.stderr)
    return collector


PCAPDROID_TRAILER_MAGIC = b"\x01\x07\x20\x21"  # 0x01072021, big-endian


def _strip_pcapdroid(pkt):
    """If a packet carries a PCAPdroid trailer (bogus Ethernet header + 32-byte trailer appended
    after the L3 data), return (clean_ip_packet, appname); otherwise (pkt, None).

    PCAPdroid frames look like [ETH(bogus) | IP | payload | trailer]. The fake Ethernet MACs are
    meaningless, so we drop down to the IP layer (no MAC is learned) and trim the trailer bytes."""
    raw = bytes(pkt)
    idx = raw.rfind(PCAPDROID_TRAILER_MAGIC, max(0, len(raw) - 40))
    if idx < 0:
        return pkt, None
    appname = None
    try:
        # trailer: magic(4) uid(4) appname(20) fcs(4)
        appname = raw[idx + 8:idx + 28].split(b"\x00", 1)[0].decode("ascii", "replace") or None
    except Exception:  # noqa: BLE001
        appname = None
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

    inner = None
    if IP in pkt:
        inner = pkt[IP]
    elif IPv6 in pkt:
        inner = pkt[IPv6]
    if inner is None:
        return pkt, appname
    # Re-parse only the real L3 bytes, dropping the appended trailer/padding.
    try:
        cls = inner.__class__
        clean = cls(bytes(inner))
        return clean, appname
    except Exception:  # noqa: BLE001
        return inner, appname


def coverage_warnings(col: Collector, device_ips: Iterable[str] | None,
                      graded_ips: Iterable[str]) -> list[str]:
    """Plain-English reasons why a capture produced no device, or missed a requested one."""
    graded = set(graded_ips)
    wanted = [ip for ip in (device_ips or []) if ip]
    seen = getattr(col, "packets_seen", 0)
    v4 = getattr(col, "packets_ipv4", 0)
    v6 = getattr(col, "packets_ipv6", 0)
    if seen == 0:
        return ["The capture contains no packets, so there is nothing to grade. "
                "Check that the device was connected and in use while capturing."]
    if v4 == 0 and v6 == 0:
        return [f"The capture has {seen} packet(s), but none of them carry IPv4 or IPv6 "
                "traffic. iotaudit cannot read Wi-Fi monitor-mode captures (encrypted 802.11 "
                "frames) or other non-IP link types. Capture in hotspot or ARP mode instead."]
    warnings: list[str] = []
    missing = [ip for ip in wanted if ip not in graded]
    if missing:
        others = sorted(
            ((ip, n) for ip, n in getattr(col, "local_sources", {}).items() if ip not in wanted),
            key=lambda x: (-x[1], x[0]),
        )[:5]
        seen_note = ""
        if others:
            seen_note = (" Local addresses that did send traffic: "
                         + ", ".join(f"{ip} ({n} packets)" for ip, n in others) + ".")
        for ip in missing:
            warnings.append(
                f"No IPv4 traffic to or from {ip} was found in the capture, so it has no grade. "
                "The device may have a new address (routers can hand out a different one after "
                "a restart), or it was offline or idle." + seen_note
            )
    elif not graded:
        if v4 == 0:
            warnings.append("The capture has only IPv6 traffic. iotaudit grades devices by "
                            "their IPv4 address, so there is no device to grade.")
        else:
            warnings.append("No IPv4 traffic from a local (private) address was found, "
                            "so there is no device to grade.")
    return warnings



def _unreadable_capture_problem(path: str) -> str | None:
    """Explain why a file that starts like a capture or a gzip file could not be opened."""
    from .pcapcheck import _GZIP_MAGIC, _PCAP_MAGICS, _PCAPNG_SHB, truncation_warning

    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            start = f.read(4)
    except OSError:
        return None
    if not (start in _PCAP_MAGICS or start == _PCAPNG_SHB or start[:2] == _GZIP_MAGIC):
        return None
    warning = truncation_warning(path)
    return warning[0].lower() + warning[1:] if warning else None


class CaptureReadError(ValueError):
    """A capture file exists but cannot be read as pcap or pcapng. The message is plain English."""


def _open_capture(path: str):
    """Open a capture with Scapy, turning its errors into a CaptureReadError."""
    from scapy.error import Scapy_Exception
    from scapy.utils import PcapReader

    if os.path.isfile(path) and os.path.getsize(path) == 0:
        raise CaptureReadError("the file is empty (0 bytes), so it has no packets. "
                               "The capture probably stopped before anything was written.")
    try:
        return PcapReader(path)
    except Scapy_Exception as exc:
        problem = _unreadable_capture_problem(path)
        if problem:
            raise CaptureReadError(problem) from exc
        if "not a supported capture file" in str(exc).lower():
            raise CaptureReadError(
                "it is not a pcap or pcapng capture file. Save the capture in pcap or pcapng "
                "format (in Wireshark: File, Save As) and try again."
            ) from exc
        if "no data could be read" in str(exc).lower():
            raise CaptureReadError("the file is too short to be a capture, "
                                   "so it has no packets.") from exc
        raise CaptureReadError(f"it could not be read as a capture file ({exc}).") from exc


def from_pcap(path: str, collector: Collector, pcapdroid: bool | None = None) -> Collector:
    """Read a pcap/pcapng. PCAPdroid captures (Android) are detected automatically: the bogus
    Ethernet header + per-packet trailer are stripped, and app names are recorded in
    collector.apps. Pass pcapdroid=True/False to force detection on/off.

    Raises OSError when the file cannot be opened and CaptureReadError when it is
    empty or not a capture file."""
    # Load the link layer and IP/DNS dissectors before opening the file. Without
    # them a fresh interpreter has no LL type 1 (Ethernet) binding, and Scapy
    # falls back to Raw packets, so the report comes out empty.
    import scapy.layers.dns  # noqa: F401
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401

    if not hasattr(collector, "apps"):
        collector.apps = {}
    with _open_capture(path) as rd:
        for pkt in rd:
            if pcapdroid is not False:
                clean, app = _strip_pcapdroid(pkt)
                if app is not None:
                    pkt = clean
                    collector.apps[app] = collector.apps.get(app, 0) + 1
                elif pcapdroid is True:
                    pkt = clean
            collector.add(pkt)
    return collector


def _dns_sections(dns):
    """Yield resource records from the answer, authority and additional sections."""
    sections = (
        (getattr(dns, "an", None), getattr(dns, "ancount", 0)),
        (getattr(dns, "ns", None), getattr(dns, "nscount", 0)),
        (getattr(dns, "ar", None), getattr(dns, "arcount", 0)),
    )
    for rr, count in sections:
        if not rr:
            continue
        if isinstance(rr, list):
            yield from rr
            continue
        for i in range(count or 0):
            try:
                yield rr[i]
            except IndexError:
                break


def _device_hostname(name: str) -> str | None:
    """Accept a local device name (foo.local or a single label), not a service or public name."""
    name = (name or "").strip().rstrip(".").lower()
    if not name or name == "local" or name.startswith("_"):
        return None
    labels = [part for part in name.split(".") if part]
    if not labels or labels[0].startswith("_"):
        return None
    if name.endswith(".local"):
        return name
    if len(labels) == 1:
        return name
    return None


_MDNS_SERVICE = re.compile(r"(?:^|\.)(_[a-z0-9-]+\._(?:tcp|udp))\.local$")
_MDNS_META = {"_services._dns-sd._udp"}


def _mdns_service_type(name: str) -> str | None:
    """Service type such as _googlecast._tcp from an mDNS PTR/SRV owner or target."""
    n = (name or "").strip().rstrip(".").lower()
    m = _MDNS_SERVICE.search(n)
    # The DNS-SD meta-query name lists service types, it is not a service itself.
    if not m or m.group(1) in _MDNS_META or "_dns-sd." in n:
        return None
    return m.group(1)


def _better_hostname(new: str, old: str) -> bool:
    """Prefer a .local name, then the shorter one, then alphabetical order."""
    new_local = new.endswith(".local")
    old_local = old.endswith(".local")
    if new_local != old_local:
        return new_local
    if len(new) != len(old):
        return len(new) < len(old)
    return new < old



# A typical device ARPs for the gateway and a few peers. These floors are
# high enough that ordinary phone, NVR or app traffic does not trip them.
ARP_SWEEP_MIN_TARGETS = 16
TCP_PROBE_MIN_PORTS = 12
TCP_PROBE_MIN_HOSTS = 10


def lan_scan_for(ip: str, col: Collector) -> dict | None:
    """Summarise ARP who-has and TCP SYN probes from one device, or None."""
    arp_targets = set(getattr(col, "arp_whohas", {}).get(ip) or [])
    syn_map = {dst: set(ports) for dst, ports in (getattr(col, "tcp_syns", {}).get(ip) or {}).items()}
    arp_n = len(arp_targets)
    host_n = len(syn_map)
    max_ports = max((len(ports) for ports in syn_map.values()), default=0)
    arp_sweep = arp_n >= ARP_SWEEP_MIN_TARGETS
    port_probe = max_ports >= TCP_PROBE_MIN_PORTS
    host_probe = host_n >= TCP_PROBE_MIN_HOSTS
    if not (arp_sweep or port_probe or host_probe):
        return None
    return {
        "arp_targets": arp_n,
        "syn_hosts": host_n,
        "syn_max_ports": max_ports,
        "arp_sweep": arp_sweep,
        "port_probe": port_probe,
        "host_probe": host_probe,
        "arp_subnets": _arp_subnet_counts(arp_targets),
    }


def _arp_subnet_counts(targets: set[str]) -> list[dict]:
    buckets: dict[str, int] = {}
    for ip in targets:
        parts = ip.split(".")
        if len(parts) != 4:
            continue
        prefix = ".".join(parts[:3]) + ".0/24"
        buckets[prefix] = buckets.get(prefix, 0) + 1
    return [{"subnet": net, "count": buckets[net]} for net in sorted(buckets, key=lambda n: (-buckets[n], n))]
