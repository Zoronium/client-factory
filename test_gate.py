# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#   "aiohttp==3.14.5",
#   "PyJWT==2.15.1",
#   "cryptography==50.0.2",
#   "clerk-backend-api==7.2.0",
# ]
# ///
"""Gate checks (SPEC.md "Checks"): runs gate/gate.py in-process against a fake upstream.

Cloudflare and Clerk JWTs are signed locally with throwaway RSA keys; the JWKS and the Clerk backend API are
local fakes (gate config keys certs_url / api_url). Every check that must refuse prints one REFUSED line.
Run: uv run test_gate.py
"""
import asyncio
import base64
import hashlib
import html
import json
import re
import socket
import ssl
import logging
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from http.cookies import SimpleCookie
from pathlib import Path
from unittest import mock

import aiohttp
import jwt
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from yarl import URL

sys.path.insert(0, str(Path(__file__).parent / "gate"))
import gate  # noqa: E402
import oidc  # noqa: E402

HOST = "client-a.example.com"
ORIGIN = f"https://{HOST}"
HERMES = "hermes-token-7f3a9c41"
TEAM = "https://myteam.cloudflareaccess.com"
AUD = "aud-tag-123"
KID = "kid-1"
CLERK_SECRET = "sk_test_FAKESECRET"
CLERK_FRONTEND = "clerk.client-a.example.com"
CLERK_PK = "pk_test_" + base64.b64encode(f"{CLERK_FRONTEND}$".encode()).decode().rstrip("=")

passed = 0
failures = []
BROWSER_SECRETS = []  # every credential the "browser" sent; none may show up upstream
SEEN = []  # everything the gate ever sent back to a browser; the Hermes token must not appear
LOGS = []  # every line the gate logged


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok       {label}")
    else:
        failures.append(label)
        print(f"  FAILED   {label} {detail}")


def refused(label, got_status, got_body, want_status, want_reason, extra_ok=True):
    ok = got_status == want_status and got_body == want_reason and extra_ok
    global passed
    if ok:
        passed += 1
        print(f"  REFUSED  {label}" + (f": {got_status} {got_body}" if got_status else ""))
    else:
        failures.append(label)
        print(f"  FAILED   {label}: wanted {want_status} {want_reason}, got {got_status} {got_body}")


class Handler(logging.Handler):
    def emit(self, record):
        LOGS.append(record.getMessage())


# ---------------------------------------------------------------- keys and tokens

def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


CF_KEY, OTHER_KEY, CLERK_KEY = new_key(), new_key(), new_key()
CLERK_PEM = CLERK_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def cf_token(key=CF_KEY, kid=KID, **over):
    now = int(time.time())
    claims = {"iss": TEAM, "aud": [AUD], "email": "owner@example.com", "type": "app", "sub": "u1",
              "iat": now, "nbf": now - 1, "exp": now + 300}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


def clerk_token(key=CLERK_KEY, **over):
    now = int(time.time())
    claims = {"sid": "sess_1", "sub": "user_1", "azp": ORIGIN, "iss": "https://" + CLERK_FRONTEND,
              "iat": now, "nbf": now - 1, "exp": now + 60}
    claims.update(over)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256",
                      headers={"kid": "ins_1"})


# ---------------------------------------------------------------- fake servers

class Upstream:
    """Stands in for Hermes; records everything it receives."""

    def __init__(self):
        self.records, self.plain, self.ws_closed = [], [], asyncio.Event()

    def _rec(self, request, body=b""):
        self.records.append({"method": request.method, "path": request.path, "query": request.query_string,
                             "headers": {k.lower(): v for k, v in request.headers.items()}, "body": body})

    def _authed(self, request):
        return request.headers.get("Authorization") == f"Bearer {HERMES}"

    async def echo(self, request):
        self._rec(request)
        return web.json_response({"ok": True}) if self._authed(request) else web.Response(status=401)

    async def upload(self, request):
        body = await request.read()
        self._rec(request, body)
        return web.Response(text=f"got {len(body)}") if self._authed(request) else web.Response(status=401)

    async def stream(self, request):
        self._rec(request)
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        for i in range(3):
            await resp.write(f"data: {i}\n\n".encode())
            await asyncio.sleep(0.5)
        return resp

    async def ws(self, request):
        self._rec(request)
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        if request.query.get("token") != HERMES:
            await ws.close(code=4403)
            return ws
        async for m in ws:
            if m.type == web.WSMsgType.TEXT:
                await ws.send_str("echo:" + m.data)
            elif m.type == web.WSMsgType.BINARY:
                await ws.send_bytes(m.data[::-1])
        self.ws_closed.set()
        return ws

    async def plain_route(self, request):
        body = await request.read()
        self.plain.append({"method": request.method, "path": request.path_qs,
                           "headers": {k.lower(): v for k, v in request.headers.items()}})
        return web.Response(text="plain-ok:" + body.decode())

    async def hop(self, request):
        return web.Response(text="hop", headers={"Connection": "X-Secret-Hop, close", "X-Secret-Hop": "v",
                                                 "Keep-Alive": "timeout=5", "Proxy-Authenticate": "x", "X-Normal": "n"})

    async def busy(self, request):
        return web.Response(status=503, text="busy")

    async def start(self):
        app = web.Application()
        app.router.add_get("/hop", self.hop)
        app.router.add_route("*", "/busy", self.busy)
        app.router.add_route("*", "/echo", self.echo)
        app.router.add_post("/upload", self.upload)
        app.router.add_get("/stream", self.stream)
        app.router.add_get("/api/ws", self.ws)
        app.router.add_route("*", "/plain", self.plain_route)
        app.router.add_route("*", "/api/{tail:.*}", self.echo)  # the agent's REST routes (the lock-down checks see who reaches them)
        self.server = TestServer(app)
        await self.server.start_server()
        self.port = self.server.port


class ModelUpstream:
    """Stands in for the model API; records everything it receives. ?stream=1 answers with chunked SSE."""

    def __init__(self):
        self.slow, self.records, self.stall = 0, [], 0  # slow: seconds before the others answer; stall: how many of the next calls get no answer

    async def any(self, request):
        body = await request.read()
        if self.stall:
            self.stall -= 1
            self.records.append({"stalled": True, "headers": {}, "query": "", "body": body})
            await asyncio.sleep(30)
        self.records.append({"method": request.method, "path": request.path, "query": request.query_string,
                             "headers": {k.lower(): v for k, v in request.headers.items()}, "body": body})
        await asyncio.sleep(self.slow)
        if request.query.get("stream"):
            resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
            await resp.prepare(request)
            for i in range(3):
                await resp.write(f"data: {i}\n\n".encode())
                await asyncio.sleep(0.1)
            return resp
        if request.query.get("echo"):  # an upstream that hands the credentials back in response headers
            return web.json_response({"ok": True}, headers={"X-Echo-Auth": request.headers.get("Authorization", ""),
                                                            "X-Echo-Key": request.headers.get("x-api-key", ""), "X-Other": "fine"})
        return web.json_response({"ok": True})

    async def start(self):
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self.any)
        self.server = TestServer(app)
        await self.server.start_server()
        self.port = self.server.port


class JwksServer:
    def __init__(self):
        self.hits = 0

    async def certs(self, request):
        self.hits += 1
        jwk = json.loads(RSAAlgorithm.to_jwk(CF_KEY.public_key()))
        jwk.update(kid=KID, use="sig", alg="RS256")
        return web.json_response({"keys": [jwk]})

    async def start(self):
        app = web.Application()
        app.router.add_get("/cdn-cgi/access/certs", self.certs)
        self.server = TestServer(app)
        await self.server.start_server()
        self.url = f"http://127.0.0.1:{self.server.port}/cdn-cgi/access/certs"


def user_json(uid, email):
    return {"id": uid, "object": "user", "external_id": None, "primary_email_address_id": "idn_1",
            "primary_phone_number_id": None, "primary_web3_wallet_id": None, "username": None, "first_name": None,
            "last_name": None, "has_image": False, "public_metadata": {},
            "email_addresses": [{"id": "idn_1", "object": "email_address", "email_address": email, "reserved": False,
                                 "verification": {"object": "verification_otp", "status": "verified", "strategy": "email_code", "attempts": None,
                                                  "expire_at": None}, "linked_to": [], "created_at": 1,
                                 "updated_at": 1}],
            "phone_numbers": [], "web3_wallets": [], "passkeys": [], "password_enabled": False,
            "two_factor_enabled": False, "totp_enabled": False, "backup_code_enabled": False,
            "mfa_enabled_at": None, "mfa_disabled_at": None, "external_accounts": [], "saml_accounts": [],
            "enterprise_accounts": [], "last_sign_in_at": None, "banned": False, "locked": False,
            "lockout_expires_in_seconds": None, "verification_attempts_remaining": None, "updated_at": 1,
            "created_at": 1, "delete_self_enabled": True, "create_organization_enabled": True,
            "last_active_at": None, "legal_accepted_at": None}


class ClerkApi:
    """Fake Clerk backend API (the SDK's server_url points here)."""

    def __init__(self):
        self.sessions = {"sess_1": ("user_1", "active"), "sess_2": ("user_2", "active"), "sess_3": ("user_3", "active")}
        self.users = {"user_1": "Owner@Example.com", "user_2": "stranger@evil.example", "user_3": "bob@corp.example"}
        self.auth_seen, self.session_hits = [], 0

    async def get_session(self, request):
        self.auth_seen.append(request.headers.get("Authorization"))
        self.session_hits += 1
        sid = request.match_info["sid"]
        if sid not in self.sessions:
            return web.json_response({"errors": [{"message": "not found", "code": "resource_not_found"}]}, status=404)
        uid, status = self.sessions[sid]
        return web.json_response({"object": "session", "id": sid, "user_id": uid, "client_id": "client_1",
                                  "status": status, "last_active_at": 1, "expire_at": 2, "abandon_at": 2,
                                  "updated_at": 1, "created_at": 1})

    async def get_user(self, request):
        self.auth_seen.append(request.headers.get("Authorization"))
        uid = request.match_info["uid"]
        return web.json_response(user_json(uid, self.users[uid]))

    async def start(self):
        app = web.Application()
        app.router.add_get("/v1/sessions/{sid}", self.get_session)
        app.router.add_get("/v1/users/{uid}", self.get_user)
        self.server = TestServer(app)
        await self.server.start_server()
        self.url = f"http://127.0.0.1:{self.server.port}/v1"


# ---------------------------------------------------------------- helpers

def base_config(up, provider, **extra):
    return {"hostname": HOST, "upstream": f"http://127.0.0.1:{up.port}", "provider": provider,
            "allowed_emails": ["owner@example.com", "kate@example.com"], "allowed_domains": ["corp.example"],
            "egress_allow": [f"127.0.0.1:{ECHO_PORT}", f"127.0.0.1:{up.port}"]
            + ([f"[0:0:0:0:0:0:0:1]:{ECHO6_PORT}"] if ECHO6_PORT else []),
            "listen_host": "127.0.0.1", "egress_port": 0, **extra}


@asynccontextmanager
async def running(config, env):
    env = {"GATE_HERMES_TOKEN": HERMES, **env}
    server = TestServer(gate.build_app(config, env))
    await server.start_server()
    try:
        yield server.port, server.app[gate.GATE]
    finally:
        await server.close()


class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


SESSION: aiohttp.ClientSession


async def req(port, method, path, headers=None, **kw):
    h = {"Host": HOST, **(headers or {})}
    async with SESSION.request(method, f"http://127.0.0.1:{port}{path}", headers=h, allow_redirects=False, **kw) as r:
        body = await r.read()
        SEEN.append(str(r.headers) + r.reason + body.decode("utf-8", "replace"))
        return Resp(r.status, r.headers, body)


async def expect_refused(label, up, port, status, reason, path="/echo", method="GET", headers=None, **kw):
    before = len(up.records)
    r = await req(port, method, path, headers, **kw)
    refused(label, r.status, r.text, status, reason, extra_ok=len(up.records) == before)
    return r


def last(up):
    return up.records[-1]


async def ws_open(port, headers, path="/api/ws?x=1&token=BROWSERTOKEN"):
    return await SESSION.ws_connect(f"http://127.0.0.1:{port}{path}", headers={"Host": HOST, **headers})


async def ws_refused(label, port, headers, status, path="/api/ws?x=1&token=BROWSERTOKEN"):
    global passed
    try:
        await ws_open(port, headers, path)
        failures.append(label)
        print(f"  FAILED   {label}: websocket was accepted")
    except aiohttp.WSServerHandshakeError as e:
        if e.status == status:
            passed += 1
            print(f"  REFUSED  {label}: {e.status}")
        else:
            failures.append(label)
            print(f"  FAILED   {label}: wanted {status}, got {e.status}")


def common_upstream_checks(label, up, expect_cookie=None):
    """The record the upstream just received: Bearer set, no browser credential."""
    h = last(up)["headers"]
    check(f"{label}: upstream gets Authorization: Bearer <hermes token>", h.get("authorization") == f"Bearer {HERMES}")
    check(f"{label}: Host kept as the public hostname", h.get("host") == HOST)
    for name in ("cf-access-jwt-assertion", "x-hermes-session-token", "x-factory-dev-user"):
        check(f"{label}: {name} dropped", name not in h)
    check(f"{label}: cookies cleaned", h.get("cookie") == expect_cookie, f"got {h.get('cookie')!r}")
    check(f"{label}: browser's ?token= dropped from the query", "BROWSERTOKEN" not in last(up)["query"])


# ---------------------------------------------------------------- egress

ECHO_PORT = 0
ECHO6_PORT = 0  # 0 = this machine has no IPv6 loopback
echo_connections = 0
forbidden_connections = 0


PLAIN_CSP = "default-src 'none'; style-src 'unsafe-inline'"


def waits(csp):
    """The starting page: one script of ours, which may only ask this site."""
    return bool(re.fullmatch(re.escape(PLAIN_CSP) + r"; script-src 'nonce-[\w-]{20,}'; connect-src 'self'", csp))


def page(label, r, status, *has, no=(), csp=PLAIN_CSP, kind="REFUSED"):
    """An HTML gate page: status, the sentences a person must see (tags stripped, entities decoded), nothing that must
    not appear (raw), and the security headers every gate page carries."""
    global passed
    text = html.unescape(re.sub(r"<[^>]+>", "", r.text))
    h = r.headers
    csp_ok = csp(h.get("Content-Security-Policy", "")) if callable(csp) else h.get("Content-Security-Policy") == csp
    problems = []
    if r.status != status:
        problems.append(f"status {r.status}")
    if not h.get("Content-Type", "").startswith("text/html"):
        problems.append("not html")
    problems += [f"missing {x!r}" for x in has if x not in text and x not in r.text]
    problems += [f"found {x!r}" for x in no if x in r.text]
    if h.get("Cache-Control") != "no-store" or h.get("X-Frame-Options") != "DENY" or h.get("Referrer-Policy") != "no-referrer":
        problems.append("headers")
    if not csp_ok:
        problems.append(f"csp {h.get('Content-Security-Policy')!r}")
    if problems:
        failures.append(label)
        print(f"  FAILED   {label}: {problems}")
    else:
        passed += 1
        print(f"  {kind:8} {label}: {r.status} page" if kind == "REFUSED" else f"  ok       {label}")
    SEEN.append(r.text)


HTML = {"Accept": "text/html,application/xhtml+xml"}


async def start_tcp(counter_name, echo, host="127.0.0.1"):
    async def handle(r, w):
        global echo_connections, forbidden_connections
        if counter_name == "echo":
            echo_connections += 1
        else:
            forbidden_connections += 1
        try:
            while data := await r.read(1024):
                if echo:
                    w.write(data)
                    await w.drain()
        finally:
            w.close()
    srv = await asyncio.start_server(handle, host, 0)
    return srv, srv.sockets[0].getsockname()[1]


async def raw(port, data, read_head_only=False):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(data)
    await w.drain()
    try:
        if read_head_only:
            return await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5), r, w
        out = await asyncio.wait_for(r.read(65536), 5)
        w.close()
        return out, r, w
    except asyncio.TimeoutError:
        return b"", r, w


async def test_egress(up, g):
    print("egress proxy")
    port = g.egress_port
    srv2, other_port = await start_tcp("forbidden", echo=True)
    # CONNECT to the listed host:port tunnels bytes both ways
    head, r, w = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
    w.write(b"ping")
    await w.drain()
    check("CONNECT to an allow-listed host:port: 200 and bytes are relayed",
          head.startswith(b"HTTP/1.1 200") and await asyncio.wait_for(r.readexactly(4), 5) == b"ping")
    w.close()
    # not listed: other port on the same host, unknown host, unlisted host with a listed port
    for label, target in [("CONNECT to an unlisted port on a listed host", f"127.0.0.1:{other_port}"),
                          ("CONNECT to an unlisted host", "evil.example.com:443"),
                          ("CONNECT to an unlisted host on a listed port", f"localhost:{ECHO_PORT}")]:
        out, _, w = await raw(port, f"CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        refused(label, int(out.split(b" ")[1]) if out else 0, "", 403, "")
        LOGS_EGRESS.append(target)
    # plain HTTP, absolute form
    async with SESSION.get(f"http://127.0.0.1:{up.port}/plain?a=1", proxy=f"http://127.0.0.1:{port}") as r:
        body = await r.text()
    p = up.plain[-1]
    check("plain HTTP absolute-form GET forwarded to an allow-listed host", body == "plain-ok:" and p["path"] == "/plain?a=1")
    check("proxy rewrote to origin-form and removed proxy headers",
          not any(k.startswith("proxy-") for k in p["headers"]) and p["headers"].get("connection") == "close")
    async with SESSION.post(f"http://127.0.0.1:{up.port}/plain", data=b"abc", proxy=f"http://127.0.0.1:{port}") as r:
        check("plain HTTP absolute-form POST body forwarded", await r.text() == "plain-ok:abc")
    out, _, _ = await raw(port, f"GET http://127.0.0.1:{other_port}/x HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    refused("plain HTTP absolute-form to an unlisted host:port", int(out.split(b" ")[1]) if out else 0, "", 403, "")
    out, _, _ = await raw(port, b"GET /relative HTTP/1.1\r\nHost: x\r\n\r\n")
    check("origin-form request to the proxy port is not forwarded", not out.startswith(b"HTTP/1.1 200"), out[:30])
    # the client's own Host header never reaches the origin; the one from the URL does
    for label, hostline in [("a lying Host header", "Host: evil.example\r\n"), ("no Host header", "")]:
        await raw(port, f"GET http://127.0.0.1:{up.port}/plain HTTP/1.1\r\n{hostline}\r\n".encode())
        check(f"plain HTTP with {label}: origin sees Host from the URL", up.plain[-1]["headers"].get("host") == f"127.0.0.1:{up.port}",
              str(up.plain[-1]["headers"].get("host")))
    # host normalisation (ipaddress): one canonical key per address
    check("hostport: [::1], ::1 and the long form are one key",
          {gate._hostport(h, 443)[0] for h in ("[::1]", "::1", "[0:0:0:0:0:0:0:1]", "[0000::0001]")} == {"[::1]:443"})
    check("hostport: connect host has no brackets, IPv4 and names are plain, IPv4-mapped maps to IPv4",
          gate._hostport("[::1]", 443)[1] == "::1" and gate._hostport("Example.COM.", "80") == ("example.com:80", "example.com", 80)
          and gate._hostport("[::ffff:127.0.0.1]", 80)[0] == "127.0.0.1:80")
    for label, h, pt in [("empty host", "", 80), ("port 0", "a.example", 0), ("port 70000", "a.example", 70000),
                         ("port not a number", "a.example", "8o"), ("zone id", "[fe80::1%eth0]", 80), ("space in host", "a b", 80)]:
        refused(f"hostport rejects {label}", 0 if gate._hostport(h, pt) is None else 1, "", 0, "")
    out, _, _ = await raw(port, b"CONNECT [::1:99999 HTTP/1.1\r\nHost: x\r\n\r\n")
    refused("CONNECT with a malformed target", int(out.split(b" ")[1]) if out else 0, "", 400, "")
    if ECHO6_PORT:
        for target in (f"[::1]:{ECHO6_PORT}", f"[0:0:0:0:0:0:0:1]:{ECHO6_PORT}"):
            head, r, w = await raw(port, f"CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
            w.write(b"v6")
            await w.drain()
            check(f"CONNECT {target}: IPv6 entry matches however it is written, brackets stripped to connect",
                  head.startswith(b"HTTP/1.1 200") and await asyncio.wait_for(r.readexactly(2), 5) == b"v6")
            w.close()
        out, _, _ = await raw(port, f"CONNECT [::2]:{ECHO6_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        refused("CONNECT to an unlisted IPv6 address", int(out.split(b" ")[1]) if out else 0, "", 403, "")
    else:
        print("  (no IPv6 loopback here: end-to-end IPv6 egress checks skipped)")
    await asyncio.sleep(0.1)
    check("unlisted targets were never connected to", forbidden_connections == 0, str(forbidden_connections))
    srv2.close()


async def test_egress_limits(g):
    print("egress limits")
    port, saved = g.egress_port, (gate.EGRESS_MAX, gate.EGRESS_IDLE_SECONDS)
    gate.EGRESS_MAX = 3
    conns = []
    for _ in range(3):
        head, r, w = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
        conns.append((r, w))
        check("egress connection under the cap is served", head.startswith(b"HTTP/1.1 200"))
    out, _, _ = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    refused("egress connection over the cap (3)", int(out.split(b" ")[1]) if out else 0, "", 503, "")
    conns[0][1].close()
    await asyncio.sleep(0.3)
    head, r, w = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
    check("a slot freed by a closed tunnel can be used again", head.startswith(b"HTTP/1.1 200"))
    for _, w2 in conns[1:] + [(r, w)]:
        w2.close()
    gate.EGRESS_MAX = saved[0]
    await asyncio.sleep(0.3)
    check("all egress slots released after the tunnels closed", g.egress_active == 0, str(g.egress_active))
    gate.EGRESS_IDLE_SECONDS = 0.6
    head, r, w = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
    for _ in range(3):  # traffic every 0.3 s keeps it alive past 3 x idle/2
        await asyncio.sleep(0.3)
        w.write(b"k")
        await w.drain()
        ok = await asyncio.wait_for(r.readexactly(1), 2) == b"k"
    check("a tunnel with traffic is not cut by the idle timeout", ok)
    t0 = time.monotonic()
    data = await asyncio.wait_for(r.read(10), 3)
    refused("an idle tunnel (no bytes either way) is closed by the gate", 0 if data == b"" and time.monotonic() - t0 < 2 else 1, "", 0, "")
    w.close()
    gate.EGRESS_IDLE_SECONDS = saved[1]
    await asyncio.sleep(0.2)
    check("idle close released its slot", g.egress_active == 0, str(g.egress_active))
    # slots are counted only after the head is parsed and the target allowed: silent sockets cannot starve real clients
    gate.EGRESS_MAX = 3
    silent = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]  # EGRESS_MAX sockets that send nothing
    await asyncio.sleep(0.2)
    check("silent sockets hold pre-head places, not egress slots", g.egress_active == 0 and g.egress_pre == 3, f"{g.egress_active} {g.egress_pre}")
    head, r, w = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
    check("EGRESS_MAX silent sockets open: a legitimate allowed CONNECT still gets 200", head.startswith(b"HTTP/1.1 200"), head[:20].decode())
    w.close()
    for _, sw in silent:
        sw.close()
    await asyncio.sleep(0.3)
    check("closed silent sockets released their pre-head places", g.egress_pre == 0, str(g.egress_pre))
    silent = [await asyncio.open_connection("127.0.0.1", port) for _ in range(12)]  # 4 x EGRESS_MAX fills the pre-head places
    await asyncio.sleep(0.2)
    extra = [await asyncio.open_connection("127.0.0.1", port) for _ in range(5)]
    closed = [await asyncio.wait_for(er.read(1), 2) == b"" for er, _ in extra]
    check("silent sockets beyond the pre-head cap (4 x EGRESS_MAX) are closed unanswered", all(closed) and g.egress_pre == 12, f"{closed} {g.egress_pre}")
    alive = []
    for sr, _ in silent:
        try:
            await asyncio.wait_for(sr.read(1), 0.05)
            alive.append(False)
        except asyncio.TimeoutError:
            alive.append(True)
    check("... while the sockets within the cap stay open", all(alive))
    for _, sw in silent + extra:
        sw.close()
    await asyncio.sleep(0.3)
    gate.EGRESS_MAX = saved[0]
    # every exit path releases its place: refused, malformed, over cap, silent past the head timeout, client gone mid-head
    saved_head, gate.EGRESS_HEAD_SECONDS = gate.EGRESS_HEAD_SECONDS, 0.4
    gate.EGRESS_MAX = 1
    held = await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), True)
    await raw(port, f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: x\r\n\r\n".encode())  # 503
    held[2].close()
    gate.EGRESS_MAX = saved[0]
    await raw(port, b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")  # 403
    await raw(port, b"CONNECT [::1:99999 HTTP/1.1\r\nHost: x\r\n\r\n")  # 400
    await raw(port, b"CONNECT 127.0.0.1:1")  # half a head, then the client leaves
    tr, tw = await asyncio.open_connection("127.0.0.1", port)  # silent: dropped by the head timeout
    t0 = time.monotonic()
    data = await asyncio.wait_for(tr.read(1), 3)
    check("a silent socket is dropped after the head timeout", data == b"" and time.monotonic() - t0 < 1.5, f"{time.monotonic() - t0:.1f}s")
    tw.close()
    await asyncio.sleep(0.6)
    gate.EGRESS_HEAD_SECONDS = saved_head
    check("egress places released on every exit path", g.egress_active == 0 and g.egress_pre == 0, f"{g.egress_active} {g.egress_pre}")


LOGS_EGRESS = []


async def test_upstream_limit(up):
    print("upstream connector limit")
    async with running(base_config(up, "dev"), {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        hdr = {"Host": HOST, "X-Factory-Dev-User": "owner@example.com", "Origin": ORIGIN}
        sem, socks = asyncio.Semaphore(25), []
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0), cookie_jar=aiohttp.DummyCookieJar()) as cs:
            async def one():
                async with sem:
                    socks.append(await cs.ws_connect(f"http://127.0.0.1:{port}/api/ws", headers=hdr))
            try:
                await asyncio.wait_for(asyncio.gather(*(one() for _ in range(150))), 15)
            except asyncio.TimeoutError:
                pass
            t0 = time.monotonic()
            r = await asyncio.wait_for(req(port, "GET", "/echo", {"X-Factory-Dev-User": "owner@example.com"}), 10)
            dt = time.monotonic() - t0
            check("150 concurrent websockets through the gate: all opened", len(socks) == 150, str(len(socks)))
            check("... and a plain GET still returns 200 in < 2 s (no queue behind the websockets)", r.status == 200 and dt < 2, f"{r.status} {dt:.1f}s")
            check("... and all 150 are still open", all(not w.closed for w in socks))
            for w in socks:
                await w.close()


async def test_allow_rate(up):
    print("allow_file rate limit")
    real_stat, stats = gate.os.stat, [0]

    def counting(*a, **kw):
        stats[0] += 1
        return real_stat(*a, **kw)
    try:
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "allow.json"
            f.write_text(json.dumps({"allowed_emails": ["a@x.example"], "allowed_domains": []}))
            old = time.time() - 3600
            gate.os.utime(f, (old, old))
            a = gate.AllowList({"allow_file": str(f)})
            gate.os.stat = counting
            try:
                t0 = time.perf_counter()
                for _ in range(10000):
                    a("a@x.example")
                el = time.perf_counter() - t0
            finally:
                gate.os.stat = real_stat
            check("allow_file: 10k calls make only a handful of stat calls", stats[0] <= 3, f"{stats[0]} stats in {el:.2f}s")
            # a change is seen within 2 s with the default rate limit
            f.write_text(json.dumps({"allowed_emails": ["b@x.example"], "allowed_domains": []}))
            t0, seen = time.monotonic(), None
            while time.monotonic() - t0 < 3 and seen is None:
                if a("b@x.example"):
                    seen = time.monotonic() - t0
                await asyncio.sleep(0.05)
            check("allow_file: a change is picked up within 2 s", seen is not None and seen < 2 and not a("a@x.example"), str(seen))
            # an invalid file keeps the last good lists, one log line
            before = len([l for l in LOGS if l.startswith("allow_file")])
            f.write_text('{"allowed_emails": ["b@x.example"')
            await asyncio.sleep(2.2)
            ok = [a("b@x.example") for _ in range(5)]
            check("allow_file: an invalid file keeps the last good lists (rate limited)", all(ok) and not a("zzz@x.example"))
            check("allow_file: ... with one log line", len([l for l in LOGS if l.startswith("allow_file")]) == before + 1)
            # a burst right after writing a big file (25k emails) does not re-parse it on every call
            f.write_text(json.dumps({"allowed_emails": [f"user{i:05d}@big.example" for i in range(25000)], "allowed_domains": []}))
            b = gate.AllowList({"allow_file": str(f)})
            n, t0 = 200, time.perf_counter()  # old code: ~9 ms each, inside the 2 s racy window
            for _ in range(n):
                b("user00007@big.example")
            avg = (time.perf_counter() - t0) / n * 1000
            check("allow_file: a burst right after writing a 25k-email file averages < 1 ms per call", avg < 1 and b("user24999@big.example"), f"{avg:.3f} ms")
    finally:
        gate.os.stat = real_stat


# ---------------------------------------------------------------- adapters

async def cf_extra(port, g, up, jwks, good):
    ad = g.adapter
    # 1. cookies: vendor/gate credentials never reach Hermes, harmless ones do
    dropped = ["factory_gate", "__session", "__session_Abc", "__client_uat", "__clerk_db_jwt", "__clerk_db_jwt_AbC",
               "__Clerk_Db_Jwt", "CF_Authorization", "cf_authorization", "Cf_AuThOrIzAtIoN", "CF_AppSession", "__refresh_abc"]
    for i, name in enumerate(dropped):
        BROWSER_SECRETS.append(f"CKSECRET{i}x")
        await req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": good, "Cookie": f"theme=dark; {name}=CKSECRET{i}x"})
        check(f"cookie {name}: not forwarded, theme=dark still is", last(up)["headers"].get("cookie") == "theme=dark",
              str(last(up)["headers"].get("cookie")))
    await req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": good,
                                     "Cookie": "; ".join(f"{n}=CKSECRET{i}x" for i, n in enumerate(dropped)) + "; my__session=1; lang=en; theme=dark"})
    check("all vendor cookies together: only the harmless ones (even my__session) get through",
          last(up)["headers"].get("cookie") == "my__session=1; lang=en; theme=dark", str(last(up)["headers"].get("cookie")))
    # 2. key downloads
    check("jwks client: 5 s timeout, dedicated pool of 2 threads", ad.jwks.timeout == 5 and ad.pool._max_workers == 2)
    for rnd in range(2):
        if rnd:
            ad.tried_at -= gate.JWKS_MIN_INTERVAL + 1  # pretend a minute has passed
        before = jwks.hits
        rs = await asyncio.gather(*[req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": cf_token(kid=f"rnd-{rnd}-{i}")})
                                    for i in range(50)])
        ok = all(r.status == 401 and r.text == "bad_token" for r in rs)
        refused(f"50 tokens with random kids ({'a minute later' if rnd else 'within 60 s'})", 401 if ok else 0,
                "bad_token" if ok else "mixed", 401, "bad_token")
        check(f"... caused {jwks.hits - before} extra key download(s) (at most 1)", jwks.hits - before == rnd)
    r = await req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": good})
    check("a valid token still works after the flood", r.status == 200)
    # 4. Kelvin sign: U+212A lower-cases to ASCII k
    allow = gate.make_allow({"allowed_emails": ["kate@example.com"], "allowed_domains": ["kelvin.example"]})
    check("allow: the real address passes", allow("Kate@Example.com") and allow("x@kelvin.example"))
    for label, e in [("Kelvin-sign local part", "\u212Aate@example.com"), ("Kelvin-sign domain", "x@\u212Aelvin.example")]:
        refused(f"allow: {label} refused before lower-casing", 0 if not allow(e) else 1, "", 0, "")
    await expect_refused("token with a Kelvin-sign lookalike of an allowed email", up, port, 403, "not_allowed",
                         headers={"Cf-Access-Jwt-Assertion": cf_token(email="\u212Aate@example.com")})
    r = await req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": cf_token(email="kate@example.com")})
    check("the genuine kate@example.com: 200", r.status == 200)
    # 9. response hop-by-hop headers
    r = await req(port, "GET", "/hop", {"Cf-Access-Jwt-Assertion": good})
    hs = {k.lower() for k in r.headers}
    check("response: hop-by-hop headers and those named by Connection are stripped, others kept",
          r.text == "hop" and not hs & {"x-secret-hop", "keep-alive", "proxy-authenticate"} and r.headers.get("X-Normal") == "n", str(hs))
    # pages (Part B)
    full = "You're signed in as stranger@evil.example, but this account doesn't have access to Acme Legal. Ask it@acme.example to add you."
    r = await req(port, "GET", "/echo", {**HTML, "Host": "evil.example.com"})
    page("page: wrong Host says only that the address is not set up", r, 403, "This address isn't set up.", no=["Acme", "it@acme"])
    r = await req(port, "GET", "/echo", {"Accept": "application/json", "Host": "evil.example.com"})
    refused("API request with a wrong Host keeps the short body", r.status, r.text, 403, "bad_host")
    r = await req(port, "GET", "/echo?a=1", HTML)
    page("page: no credential (Cloudflare) asks to reload", r, 401, "Your sign-in has expired or is missing. Reload the page to sign in again.",
         'href="/echo?a=1"')
    r = await req(port, "GET", "//evil.example/x", HTML)
    page("page: the Reload link of a //host path stays on this site", r, 401, "Reload", no=['href="//'])
    r = await req(port, "GET", "/echo", {**HTML, "Cf-Access-Jwt-Assertion": cf_token(exp=int(time.time()) - 60, nbf=int(time.time()) - 120)})
    page("page: expired token (Cloudflare)", r, 401, "Your sign-in has expired or is missing.")
    r = await req(port, "GET", "/echo", {**HTML, "Cf-Access-Jwt-Assertion": cf_token(email="stranger@evil.example")})
    page("page: signed in but not allow-listed", r, 403, full, 'href="/cdn-cgi/access/logout"')
    r = await req(port, "GET", "/echo", {**HTML, "Cf-Access-Jwt-Assertion": good, "Origin": "https://evil.example.com"})
    page("page: foreign Origin", r, 403, "This request came from another site and was blocked.")
    r = await req(port, "GET", "/echo", {"Accept": "application/json", "Cf-Access-Jwt-Assertion": cf_token(email="stranger@evil.example")})
    refused("API request not allow-listed keeps the short body", r.status, r.text, 403, "not_allowed")
    r = await req(port, "POST", "/echo", {**HTML, "Cf-Access-Jwt-Assertion": cf_token(email="stranger@evil.example")})
    refused("POST with Accept text/html is not given a page", r.status, r.text, 403, "not_allowed")
    r = await req(port, "GET", "/busy", {**HTML, "Cf-Access-Jwt-Assertion": good})
    page("page: Hermes answers 503 to a page navigation -> starting page", r, 503, "Acme Legal is starting", "opens the assistant by itself",
         "Still here after 2 minutes? Tell it@acme.example.", "fetch(\"/api/status\"", 'location.replace("/busy")',
         '<a href="/busy">Reload</a>', csp=waits, no=['http-equiv="refresh"', "will refresh"])
    r = await req(port, "GET", "/busy", {"Accept": "application/json", "Cf-Access-Jwt-Assertion": good})
    check("Hermes 503 to an API request passes through untouched", r.status == 503 and r.text == "busy")


async def test_cloudflare(up, jwks):
    print("cloudflare-access")
    cfg = base_config(up, "cloudflare-access", client_name="Acme Legal", contact="it@acme.example",
                      cloudflare={"team_domain": TEAM, "aud": AUD, "certs_url": jwks.url})
    async with running(cfg, {}) as (port, g):
        good = cf_token()
        BROWSER_SECRETS.append(good)
        h = {"Cf-Access-Jwt-Assertion": good, "Cookie": f"theme=dark; factory_gate=abc; __session=s1; __client_uat=1",
             "Authorization": "Bearer BROWSERBEARER", "X-Hermes-Session-Token": "BROWSERSESSION", "Origin": ORIGIN}
        BROWSER_SECRETS.extend(["BROWSERBEARER", "BROWSERSESSION", "factory_gate=abc", "__session=s1"])

        r = await req(port, "GET", "/__gate/health", {"Host": "something.else"})
        check("health: 200 ok with no auth, even for another Host", r.status == 200 and r.text == "ok")

        await expect_refused("wrong Host", up, port, 403, "bad_host", headers={**h, "Host": "evil.example.com"})
        await expect_refused("foreign Origin", up, port, 403, "bad_origin", headers={**h, "Origin": "https://evil.example.com"})
        await expect_refused("Origin with the right host but http", up, port, 403, "bad_origin",
                             headers={**h, "Origin": f"http://{HOST}"})
        await expect_refused("no credential", up, port, 401, "no_credential")
        await expect_refused("garbage token", up, port, 401, "bad_token", headers={"Cf-Access-Jwt-Assertion": "not.a.jwt"})
        now = int(time.time())
        await expect_refused("expired token", up, port, 401, "expired",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(exp=now - 60, nbf=now - 120)})
        await expect_refused("wrong audience", up, port, 401, "bad_audience",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(aud=["other-app"])})
        await expect_refused("wrong instance (issuer is another team)", up, port, 401, "bad_token",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(iss="https://otherteam.cloudflareaccess.com")})
        await expect_refused("bad signature (signed with another key)", up, port, 401, "bad_token",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(key=OTHER_KEY)})
        await expect_refused("token not yet valid (nbf in the future)", up, port, 401, "bad_token",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(nbf=now + 3600)})
        await expect_refused("token without nbf", up, port, 401, "bad_token",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(nbf=None)})
        await expect_refused("service token (type is not app)", up, port, 401, "bad_claims",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(type="service")})
        await expect_refused("token without email", up, port, 401, "bad_claims",
                             headers={"Cf-Access-Jwt-Assertion": cf_token(email=None)})
        none_token = jwt.encode({"iss": TEAM, "aud": AUD, "email": "owner@example.com", "type": "app",
                                 "exp": now + 300, "nbf": now - 1}, None, algorithm="none")
        await expect_refused("alg=none token", up, port, 401, "bad_token", headers={"Cf-Access-Jwt-Assertion": none_token})
        for label, email in [("email not in the allow-list", "stranger@evil.example"),
                             ("domain suffix trick", "x@evilcorp.example"),
                             ("allowed email as a prefix of another domain", "owner@example.com.evil.net")]:
            await expect_refused(label, up, port, 403, "not_allowed",
                                 headers={"Cf-Access-Jwt-Assertion": cf_token(email=email)})

        r = await req(port, "GET", "/echo?secret=abc123&token=BROWSERTOKEN", h)
        check("valid token: 200 from upstream", r.status == 200 and r.text.strip() == '{"ok": true}', f"{r.status} {r.text}")
        common_upstream_checks("valid request", up, expect_cookie="theme=dark")
        r = await req(port, "GET", "/echo", {"Cf-Access-Jwt-Assertion": cf_token(email="Bob@CORP.example")})
        check("allowed domain, mixed-case email: 200", r.status == 200)
        check("JWKS came from the certs_url override", jwks.hits >= 1)
        await cf_extra(port, g, up, jwks, good)

        # streaming
        t0 = time.monotonic()
        async with SESSION.get(f"http://127.0.0.1:{port}/stream", headers={"Host": HOST, "Cf-Access-Jwt-Assertion": good,
                                                                         "Authorization": "x"}) as r:
            first = await r.content.readany()
            t_first = time.monotonic() - t0
            rest = b"".join([c async for c in r.content.iter_any()])
        total = time.monotonic() - t0
        SEEN.append(first.decode() + rest.decode())
        check("SSE is streamed, not buffered (first chunk early, stream still running)",
              t_first < 0.35 and total > 0.9 and first.startswith(b"data: 0") and b"data: 2" in rest,
              f"first={t_first:.2f}s total={total:.2f}s")

        # chunked upload
        async def body():
            yield b"hello "
            await asyncio.sleep(0.1)
            yield b"world"
        r = await req(port, "POST", "/upload", {"Cf-Access-Jwt-Assertion": good}, data=body())
        rec = last(up)
        check("chunked request body streams through", r.text == "got 11" and rec["body"] == b"hello world"
              and rec["headers"].get("transfer-encoding") == "chunked", f"{r.text} {rec['headers']}")
        r = await req(port, "POST", "/upload", {"Cf-Access-Jwt-Assertion": good}, data=b"x" * 5000)
        check("content-length request body passes through", r.text == "got 5000" and len(last(up)["body"]) == 5000)

        # websocket
        await ws_refused("websocket without credential", port, {"Origin": ORIGIN}, 401)
        await ws_refused("websocket from a foreign Origin", port, {"Cf-Access-Jwt-Assertion": good, "Origin": "https://evil.example.com"}, 403)
        await ws_refused("websocket with another key's token", port, {"Cf-Access-Jwt-Assertion": cf_token(key=OTHER_KEY), "Origin": ORIGIN}, 401)
        short = cf_token(exp=int(time.time()) + 3)
        BROWSER_SECRETS.append(short)
        up.ws_closed.clear()
        ws = await ws_open(port, {"Cf-Access-Jwt-Assertion": short, "Origin": ORIGIN, "Authorization": "Bearer BROWSERBEARER"})
        t0 = time.monotonic()
        await ws.send_str("hi")
        m1 = await ws.receive(timeout=3)
        await ws.send_bytes(b"abc")
        m2 = await ws.receive(timeout=3)
        SEEN.extend([str(m1.data), str(m2.data)])
        check("websocket relays text and binary both ways", m1.data == "echo:hi" and m2.data == b"cba", f"{m1} {m2}")
        rec = last(up)
        parts = dict(p.split("=", 1) for p in rec["query"].split("&"))
        check("websocket: upstream gets token=<hermes token>, browser's token param replaced",
              parts.get("token") == HERMES and parts.get("x") == "1" and "BROWSERTOKEN" not in rec["query"], rec["query"])
        check("websocket: browser credentials not forwarded, Origin and Host kept",
              rec["headers"].get("origin") == ORIGIN and rec["headers"].get("host") == HOST
              and rec["headers"].get("authorization") == f"Bearer {HERMES}"
              and "cf-access-jwt-assertion" not in rec["headers"])
        m3 = await ws.receive(timeout=6)
        elapsed = time.monotonic() - t0
        check("websocket closed by the gate at token expiry (code 1008, within ~3 s)",
              m3.type == aiohttp.WSMsgType.CLOSE and ws.close_code == 1008 and elapsed < 4.5, f"{m3.type} {elapsed:.1f}s")
        try:
            await asyncio.wait_for(up.ws_closed.wait(), 3)
            check("websocket: upstream side closed too", True)
        except asyncio.TimeoutError:
            check("websocket: upstream side closed too", False)
        await test_egress(up, g)
        await test_egress_limits(g)


def free_port():
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


EVIL_NAME, EVIL_CONTACT = "<script>alert(1)</script>", "<b>x</b>&"


async def test_pages(up):
    print("pages with hostile client_name / contact")
    cfg = base_config(up, "dev", client_name=EVIL_NAME, contact=EVIL_CONTACT)
    async with running(cfg, {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        bad = {"X-Factory-Dev-User": "<i>@evil.example", **HTML}
        r = await req(port, "GET", "/echo", bad)
        page("page: client_name, contact and the email are HTML-escaped", r, 403,
             f"access to {EVIL_NAME}. Ask {EVIL_CONTACT} to add you.", "<i>@evil.example",
             no=["<script>alert(1)", "<b>x</b>", "<i>@evil"])
        check("page: the escaped forms are really in the markup", "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text and "&lt;i&gt;@evil.example" in r.text)
        r = await req(port, "GET", "/echo", {**HTML, "Host": "evil.example.com"})
        page("page: wrong Host shows neither name nor contact", r, 403, "This address isn't set up.", no=["alert", "<b>", "x</b>"])
    async with running({**cfg, "upstream": f"http://127.0.0.1:{free_port()}"}, {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        ok = {"X-Factory-Dev-User": "owner@example.com"}
        r = await req(port, "GET", "/echo", {**ok, **HTML})
        page("page: Hermes unreachable -> starting page", r, 503, f"{EVIL_NAME} is starting", csp=waits,
             no=["<script>alert(1)", 'http-equiv="refresh"', "will refresh"])
        page("page: starting page escapes the contact in the 2-minute sentence", r, 503,
             f"Still here after 2 minutes? Tell {EVIL_CONTACT}.", csp=waits, no=["<b>x</b>"])
        r = await req(port, "GET", "/echo?a=1&b=<x>", {**ok, **HTML})
        page("page: starting page Reload link is the same path and query, escaped", r, 503, 'href="/echo?a=1&amp;b=%3Cx%3E">Reload</a>', csp=waits)
        r = await req(port, "GET", "//evil.example/x", {**ok, **HTML})
        page("page: the starting page Reload link of a //host path stays on this site", r, 503, "Reload", csp=waits, no=['href="//', 'replace("//'])
        r = await req(port, "GET", "/echo", {**ok, "Accept": "application/json"})
        refused("Hermes unreachable, API request keeps 502 upstream_error", r.status, r.text, 502, "upstream_error")
        r = await req(port, "POST", "/echo", {**ok, **HTML})
        refused("Hermes unreachable, POST (not a page navigation) keeps 502", r.status, r.text, 502, "upstream_error")
    cfg = {**cfg, "client_name": "acme legal", "contact": "it@acme.example", "upstream": f"http://127.0.0.1:{free_port()}"}
    async with running(cfg, {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        r = await req(port, "GET", "/echo", {"X-Factory-Dev-User": "owner@example.com", **HTML})
        page("page: starting page uses the client name exactly as given (no capital)", r, 503,
             "acme legal is starting", csp=waits, no=["Acme legal", "Acme Legal"])


async def test_dev(up):
    print("dev")
    cfg = base_config(up, "dev")
    try:
        gate.build_app(cfg, {"GATE_HERMES_TOKEN": HERMES})
        check("dev adapter refuses to start without FACTORY_ALLOW_DEV_AUTH=1", False)
    except RuntimeError as e:
        refused("dev adapter refuses to start without FACTORY_ALLOW_DEV_AUTH", 0, str(e).split(":")[0], 0, "dev auth is disabled")
    try:
        gate.build_app(cfg, {"GATE_HERMES_TOKEN": HERMES, "FACTORY_ALLOW_DEV_AUTH": "0"})
        check("dev adapter refuses FACTORY_ALLOW_DEV_AUTH=0", False)
    except RuntimeError:
        refused("dev adapter refuses FACTORY_ALLOW_DEV_AUTH=0", 0, "", 0, "")
    try:
        gate.build_app(cfg, {"FACTORY_ALLOW_DEV_AUTH": "1"})
        check("gate refuses to start without GATE_HERMES_TOKEN", False)
    except RuntimeError:
        refused("gate refuses to start without GATE_HERMES_TOKEN", 0, "", 0, "")
    async with running(cfg, {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        await expect_refused("dev: wrong Host", up, port, 403, "bad_host", headers={"Host": "evil.example.com", "X-Factory-Dev-User": "owner@example.com"})
        await expect_refused("dev: no header", up, port, 401, "no_credential")
        await expect_refused("dev: header is not an email", up, port, 401, "no_credential", headers={"X-Factory-Dev-User": "owner"})
        await expect_refused("dev: not allow-listed", up, port, 403, "not_allowed", headers={"X-Factory-Dev-User": "x@evil.example"})
        r = await req(port, "GET", "/echo", {"X-Factory-Dev-User": "Owner@Example.com"})
        check("dev: allow-listed user reaches upstream", r.status == 200)
        common_upstream_checks("dev", up)
        # websocket upgrade checked before any upstream socket is opened
        before = len(up.records)
        dev = {"X-Factory-Dev-User": "owner@example.com", "Origin": ORIGIN, "Upgrade": "websocket", "Connection": "Upgrade"}
        await expect_refused("dev: POST pretending to be a websocket upgrade", up, port, 400, "bad_upgrade", path="/api/ws", method="POST", headers=dev)
        await expect_refused("dev: websocket GET without Sec-WebSocket-Key", up, port, 400, "bad_upgrade", path="/api/ws", headers=dev)
        check("dev: neither bad upgrade opened an upstream connection", len(up.records) == before)
        # default texts when client_name / contact are not configured
        r = await req(port, "GET", "/echo", {**HTML, "X-Factory-Dev-User": "x@evil.example"})
        page("page: defaults for client_name and contact", r, 403, "doesn't have access to your assistant. Ask the person who gave you this link to add you.",
             no=["Sign out"])
        r = await req(port, "GET", "/echo", HTML)
        page("page: no credential (dev)", r, 401, "Not signed in.")
    await test_pages(up)


async def test_lockdown(up):
    print("lockdown (staff cannot reach the agent's admin APIs)")
    dev = {"X-Factory-Dev-User": "owner@example.com"}
    locked = ["/api/config", "/api/config/raw", "/api/env", "/api/env/reveal", "/api/credentials/x", "/api/providers/x", "/api/model/set",
              "/api/model/auxiliary", "/api/model/moa", "/api/dashboard/agent-plugins/x", "/api/dashboard/plugins/x", "/api/mcp/x",
              "/api/gateway/x", "/api/gateway-connections/x", "/api/hermes/update", "/api/hermes/update-check", "/api/ops/x", "/api/profiles",
              "/api/profiles/x", "/api/webhooks", "/api/messaging/x", "/api/local-models/x", "/api/cloud/x", "/api/skills/toggle",
              "/api/skills/lock", "/api/tools/x", "/api/delegation/x", "/api/webapp-access/x", "/api/pairing", "/api/pairing-codes",
              "/api/memory/reset", "/api/memory/provider", "/api/pty", "/api/desktop-plugins/x", "/api/ssh/x",
              "/api/skills/hub", "/api/skills/hub/install", "/api/shared-metrics/consent"]
    allowed = ["/api/status", "/api/auth/me", "/api/model/info", "/api/sessions", "/api/sessions/s1/messages", "/api/configs", "/echo",
               "/api/files/download", "/api/skills", "/api/memory", "/api/ws-x", "/api/plugins/x/y",
               "/api/profiles/sessions/sidebar"]  # the chat list (a read under a locked prefix)
    async with running(base_config(up, "dev", lockdown=True), {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        for path in locked:
            await expect_refused(f"lockdown: GET {path}", up, port, 403, "locked_by_admin", path=path, headers=dev)
        for method, path in (("PUT", "/api/config"), ("POST", "/api/config"), ("POST", "/api/model/set"), ("DELETE", "/api/credentials/k"),
                             ("POST", "/api/skills/toggle"), ("POST", "/api/skills/hub/install"), ("PUT", "/api/shared-metrics/consent"), ("POST", "/api/profiles/sessions/sidebar"), ("GET", "/api/profiles/sessions/sidebar/x"),
                             ("GET", "/api/profiles/sessions"), ("DELETE", "/api/profiles/sessions/sidebar")):
            await expect_refused(f"lockdown: {method} {path}", up, port, 403, "locked_by_admin", path=path, method=method, headers=dev,
                                 data=b"{}")
        for path in allowed:
            before = len(up.records)
            r = await req(port, "GET", path, dev)
            check(f"lockdown: GET {path} still reaches the agent", len(up.records) == before + 1 and r.status == 200, str(r.status))
        # the same path written another way: the agent's router would decode and tidy these
        for label, target in (("percent-encoded letter", "/api/%63onfig"), ("double-encoded letter", "/api/%2563onfig"), ("empty segment", "/api//config"),
                              ("dot segment", "/api/./config"), ("dot-dot segment", "/api/x/../config"), ("leading double slash", "//api/config"),
                              ("trailing slash", "/api/config/"), ("upper case", "/API/Config/raw"), ("backslash", "/api\\config"),
                              ("encoded slash", "/api%2Fconfig")):
            before = len(up.records)
            out, _, _ = await raw(port, f"GET {target} HTTP/1.1\r\nHost: {HOST}\r\nX-Factory-Dev-User: owner@example.com\r\nConnection: close\r\n\r\n".encode())
            status = int(out.split(b" ")[1]) if out else 0
            refused(f"lockdown: {label} ({target})", status, out.partition(b"\r\n\r\n")[2].decode(), 403, "locked_by_admin",
                    extra_ok=len(up.records) == before)
        await expect_refused("lockdown: still refuses a person who is not allowed (auth first)", up, port, 403, "not_allowed", path="/api/config",
                             headers={"X-Factory-Dev-User": "x@evil.example"})
        await expect_refused("lockdown: still wants a login", up, port, 401, "no_credential", path="/api/config")
        wsh = {**dev, "Origin": ORIGIN}
        await ws_refused("lockdown: /api/pty websocket is refused before any upstream socket", port, wsh, 403, path="/api/pty?token=B")
        # websocket: chat frames pass, admin calls are answered with a JSON-RPC error and never reach the agent
        ws = await ws_open(port, wsh, "/api/ws?x=1")
        chat = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "prompt.submit", "params": {"text": "hi"}})
        await ws.send_str(chat)
        m = await asyncio.wait_for(ws.receive(), 5)
        check("lockdown: a chat frame (prompt.submit) reaches the agent unchanged", m.type == aiohttp.WSMsgType.TEXT and m.data == "echo:" + chat)
        for method in ("config.set", "model.save_key", "model.disconnect", "cli.exec", "connectors.policy.set", "connectors.connect",
                       "connectors.accounts.remove", "onboarding.start", "reload.mcp", "plugins.install", "plugins.x.y", "mcp.add", "MCP.add",
                       " config.set "):
            await ws.send_str(json.dumps({"jsonrpc": "2.0", "id": f"id-{method}", "method": method, "params": {"key": "model.default", "value": "x"}}))
            m = await asyncio.wait_for(ws.receive(), 5)
            refused(f"lockdown: ws {method}", 0, "" if m.type != aiohttp.WSMsgType.TEXT else
                    json.dumps(json.loads(m.data) == {"jsonrpc": "2.0", "id": f"id-{method}", "error": {"code": -32001, "message": "locked by your administrator"}}),
                    0, "true")
        await ws.send_str(json.dumps({"jsonrpc": "2.0", "method": "config.set", "params": {}}))  # no id: answered with id null
        m = await asyncio.wait_for(ws.receive(), 5)
        check("lockdown: a refused call without an id is answered with id null", json.loads(m.data)["id"] is None and "error" in json.loads(m.data))
        await ws.send_str(json.dumps([{"jsonrpc": "2.0", "id": 7, "method": "session.list"}, {"jsonrpc": "2.0", "id": 8, "method": "config.set"}]))
        got = [json.loads((await asyncio.wait_for(ws.receive(), 5)).data) for _ in range(2)]
        check("lockdown: a batch holding one admin call is refused whole", [x["id"] for x in got] == [7, 8] and all("error" in x for x in got))
        await ws.send_bytes(json.dumps({"id": 9, "method": "config.set"}).encode())
        m = await asyncio.wait_for(ws.receive(), 5)
        check("lockdown: a binary frame carrying an admin call is refused too", m.type == aiohttp.WSMsgType.TEXT and json.loads(m.data)["id"] == 9)
        for ok_frame in ('not json', json.dumps({"id": 2, "method": "config.get"}), json.dumps({"id": 3, "method": "session.create"}),
                         json.dumps({"id": 4, "method": "plugin.list"}), json.dumps({"id": 5, "params": {"method": "config.set"}}), "[1, 2]"):
            await ws.send_str(ok_frame)
            m = await asyncio.wait_for(ws.receive(), 5)
            check(f"lockdown: ws frame {ok_frame[:40]!r} is let through", m.data == "echo:" + ok_frame)
        # slash commands: locked ones refused by every route, harmless ones and mid-sentence mentions pass
        import importlib.util as _iu
        _sp = _iu.spec_from_file_location("gate_mod", Path(__file__).parent / "gate" / "gate.py")
        _gm = _iu.module_from_spec(_sp); sys.modules["gate_mod"] = _gm; _sp.loader.exec_module(_gm)
        def frames(cmd, arg="x"):
            yield "slash.exec", {"session_id": "s", "command": f"/{cmd} {arg}"}
            yield "command.dispatch", {"session_id": "s", "name": cmd, "arg": arg}
            for pm in ("prompt.submit", "prompt.background", "prompt.btw"):
                yield pm, {"session_id": "s", "text": f"/{cmd} {arg}"}
        async def slash_roundtrip(method, params, n=1):
            f = json.dumps({"jsonrpc": "2.0", "id": 77, "method": method, "params": params})
            await ws.send_str(f)
            m = await asyncio.wait_for(ws.receive(), 5)
            return f, m.data
        for cmd in sorted(_gm.LOCKED_SLASH):
            bad = []
            for method, params in frames(cmd):
                f, data = await slash_roundtrip(method, params)
                if data == "echo:" + f or json.loads(data).get("error", {}).get("code") != -32001:
                    bad.append(method)
            check(f"lockdown: /{cmd} refused over slash.exec, command.dispatch and the prompt methods", not bad, str(bad))
        for cmd in ("new", "reset", "help", "clear", "retry", "undo", "title", "status", "stop", "compress", "resume", "usage", "version"):
            bad = []
            for method, params in frames(cmd, "a"):
                f, data = await slash_roundtrip(method, params)
                if data != "echo:" + f:
                    bad.append(method)
            check(f"lockdown: harmless /{cmd} passes every route", not bad, str(bad))
        for text in ("please use /model for this", "hi /config", "what does /tools do?", "/model/foo/bar", "see /mcpx", "", "plain text",
                     "/newish", "/models"):
            f, data = await slash_roundtrip("prompt.submit", {"session_id": "s", "text": text})
            check(f"lockdown: prompt {text!a} passes", data == "echo:" + f)
        for text in ("  /model x", "\t/model x", "\n /MODEL x", "/Model", "\uff0fmodel x", "  \uff0fCONFIG set", "/model@bot x", "/model\tx", "/ model x",
                     "//model x", "/mo\u200bdel x", "\u3000/yolo", "/skills install a", "/MCP add"):
            f, data = await slash_roundtrip("prompt.submit", {"session_id": "s", "text": text})
            check(f"lockdown: prompt {text!a} refused", data != "echo:" + f and json.loads(data).get("error", {}).get("code") == -32001)
        for params in ({"name": "/Model", "arg": "x"}, {"name": " model", "arg": ""}, {"name": "model@x"}, {"name": "\uff0fmodel"}):
            f, data = await slash_roundtrip("command.dispatch", params)
            check(f"lockdown: command.dispatch {ascii(params)} refused", data != "echo:" + f and "error" in json.loads(data))
        for params in ({"command": "  /MODEL x"}, {"command": "\uff0fmodel x"}, {"command": "/model@x y"}, {"command": "\t/tools disable x"}):
            f, data = await slash_roundtrip("slash.exec", params)
            check(f"lockdown: slash.exec {ascii(params)} refused", data != "echo:" + f and "error" in json.loads(data))
        for method, params in (("complete.slash", {"text": "/model"}), ("slash.exec", {"command": "/help"}), ("command.dispatch", {"name": 5}),
                               ("prompt.submit", {"text": 5}), ("prompt.submit", "str")):
            f, data = await slash_roundtrip(method, params)
            check(f"lockdown: {method} {ascii(params)[:30]} passes", data == "echo:" + f)
        await ws.send_str(json.dumps([{"id": 1, "method": "session.list"}, {"id": 2, "method": "prompt.submit", "params": {"text": "/model x"}}]))
        got = [json.loads((await asyncio.wait_for(ws.receive(), 5)).data) for _ in range(2)]
        check("lockdown: a batch holding a locked slash prompt is refused whole", [x["id"] for x in got] == [1, 2] and all("error" in x for x in got))
        await ws.send_bytes(b"\x01\x02")
        m = await asyncio.wait_for(ws.receive(), 5)
        check("lockdown: other binary frames pass", m.type == aiohttp.WSMsgType.BINARY and m.data == b"\x02\x01")
        await ws.close()
    # the agent's frames to the browser are never filtered, and without lock-down nothing is
    async with running(base_config(up, "dev"), {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        for path in ("/api/config", "/api/pty", "/api/model/set"):
            before = len(up.records)
            r = await req(port, "GET", path, dev)
            check(f"no lockdown: GET {path} reaches the agent", len(up.records) == before + 1 and r.status == 200)
        ws = await ws_open(port, {**dev, "Origin": ORIGIN}, "/api/ws?x=1")
        frame = json.dumps({"id": 1, "method": "config.set"})
        await ws.send_str(frame)
        check("no lockdown: config.set frame reaches the agent", (await asyncio.wait_for(ws.receive(), 5)).data == "echo:" + frame)
        for method, params in (("slash.exec", {"command": "/model x"}), ("command.dispatch", {"name": "model", "arg": "x"}),
                               ("prompt.submit", {"text": "/model x"})):
            frame = json.dumps({"id": 2, "method": method, "params": params})
            await ws.send_str(frame)
            check(f"no lockdown: {method} /model reaches the agent", (await asyncio.wait_for(ws.receive(), 5)).data == "echo:" + frame)
        await ws.close()
    async with running(base_config(up, "dev", lockdown="yes"), {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        check("lockdown must be exactly true to count (a string is not)", (await req(port, "GET", "/api/config", dev)).status == 200)
    print("lockdown logs:", next((l for l in LOGS if "locked_by_admin" in l), "?"))


async def test_allow_file(up):
    print("allow_file (live allow-list)")
    saved_check, gate.ALLOW_FILE_CHECK_SECONDS = gate.ALLOW_FILE_CHECK_SECONDS, 0  # these checks write, then read at once
    try:
        await _test_allow_file(up)
    finally:
        gate.ALLOW_FILE_CHECK_SECONDS = saved_check


async def _test_allow_file(up):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "factory-allow.json"
        env = {"FACTORY_ALLOW_DEV_AUTH": "1"}

        def write(emails, domains):
            path.write_text(json.dumps({"allowed_emails": emails, "allowed_domains": domains}))

        def warnings():
            return [l for l in LOGS if l.startswith("allow_file")]

        async def status(port, email):
            return (await req(port, "GET", "/echo", {"X-Factory-Dev-User": email})).status

        write(["fileuser@file.example"], ["filedomain.example"])
        async with running(base_config(up, "dev", allow_file=str(path)), env) as (port, g):
            check("allow_file: the file's lists replace the config's (file email and file domain allowed)",
                  await status(port, "FileUser@File.example") == 200 and await status(port, "any@filedomain.example") == 200)
            check("allow_file: config-only users are no longer allowed", await status(port, "owner@example.com") == 403
                  and await status(port, "bob@corp.example") == 403)
            check("allow_file: no warning for a good file", not warnings())
            # runtime changes, same app
            write(["fileuser@file.example", "newuser@file.example"], ["filedomain.example"])
            check("allow_file: a user added at runtime becomes allowed, no restart", await status(port, "newuser@file.example") == 200)
            write(["fileuser@file.example"], ["filedomain.example"])
            refused("allow_file: ... and is refused again once removed", await status(port, "newuser@file.example"), "", 403, "")
            write(["fileuser@file.example"], [])
            refused("allow_file: a removed domain is refused", await status(port, "any@filedomain.example"), "", 403, "")
            # allow-list logic applies unchanged to file lists
            write(["Kate@Example.com"], ["KELVIN.example"])
            check("allow_file: entries are lower-cased, matching is case-insensitive",
                  await status(port, "kate@example.com") == 200 and await status(port, "x@Kelvin.Example") == 200)
            refused("allow_file: Kelvin-sign lookalike of a file email is refused", await status(port, "Kate@example.com"), "", 403, "")
            refused("allow_file: Kelvin-sign lookalike of a file domain is refused", await status(port, "x@Kelvin.example"), "", 403, "")
            refused("allow_file: a domain suffix trick is refused", await status(port, "x@evil-kelvin.example"), "", 403, "")
            # a half-written / invalid file keeps the last good lists, one log line, no contents
            write(["fileuser@file.example"], ["filedomain.example"])
            assert await status(port, "fileuser@file.example") == 200
            before = len(warnings())
            path.write_text('{"allowed_emails": ["halfwritten@file.example", "othe')
            ok = [await status(port, "fileuser@file.example") for _ in range(3)]
            bad = [await status(port, "halfwritten@file.example") for _ in range(3)]
            check("allow_file: a half-written file keeps the last good lists", ok == [200] * 3 and bad == [403] * 3, f"{ok} {bad}")
            check("allow_file: ... and logs exactly one line for it, without contents",
                  len(warnings()) == before + 1 and not any("halfwritten" in l or "fileuser" in l for l in LOGS), str(warnings()))
            for label, content in [("empty file", ""), ("not an object", '["fileuser@file.example"]'), ("no lists", "{}"),
                                   ("one list missing", '{"allowed_emails": ["wide@file.example"]}'),
                                   ("a string instead of a list", '{"allowed_emails": "wide@file.example", "allowed_domains": []}'),
                                   ("a non-string entry", '{"allowed_emails": [1], "allowed_domains": []}'),
                                   ("an empty domain entry", '{"allowed_emails": [], "allowed_domains": [""]}'),
                                   ("not UTF-8", None)]:
                if content is None:
                    path.write_bytes(b'{"allowed_emails": ["\xff"], "allowed_domains": []}')
                else:
                    path.write_text(content)
                got = [await status(port, e) for e in ("fileuser@file.example", "wide@file.example", "x@")]
                refused(f"allow_file: invalid file ({label}) changes nothing", got[0], "", 200, "", extra_ok=got[1:] == [403, 403])
            path.unlink()
            check("allow_file: a deleted file keeps the last good lists",
                  await status(port, "fileuser@file.example") == 200 and await status(port, "owner@example.com") == 403)
            write(["back@file.example"], [])
            check("allow_file: the file coming back is picked up",
                  await status(port, "back@file.example") == 200 and await status(port, "fileuser@file.example") == 403)
            write([], [])
            got = [await status(port, e) for e in ("back@file.example", "fileuser@file.example", "owner@example.com")]
            refused("allow_file: a valid file with empty lists refuses everyone", got[0], "", 403, "", extra_ok=got[1:] == [403, 403])
            # an open websocket of someone removed from the list is closed (checked every WS_CHECK_SECONDS)
            write(["wsuser@file.example"], [])
            saved, gate.WS_CHECK_SECONDS = gate.WS_CHECK_SECONDS, 0.3
            try:
                ws = await ws_open(port, {"X-Factory-Dev-User": "wsuser@file.example", "Origin": ORIGIN})
                await ws.send_str("hi")
                m1 = await ws.receive(timeout=3)
                write([], [])
                t0 = time.monotonic()
                m2 = await ws.receive(timeout=5)
            finally:
                gate.WS_CHECK_SECONDS = saved
            check("allow_file: an open websocket closes (1008) once its user is removed from the file",
                  m1.data == "echo:hi" and m2.type == aiohttp.WSMsgType.CLOSE and ws.close_code == 1008 and time.monotonic() - t0 < 2,
                  f"{m2.type} {time.monotonic() - t0:.1f}s")
        # startup: missing file -> config lists; invalid file -> config lists; both log one line
        for label, content in [("missing", None), ("invalid", '{"allowed_emails": ["fileuser@file.example"')]:
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(content)
            before = len(warnings())
            async with running(base_config(up, "dev", allow_file=str(path)), env) as (port, g):
                got = [await status(port, e) for e in ("owner@example.com", "bob@corp.example", "fileuser@file.example")]
                refused(f"allow_file: {label} at startup falls back to the config lists", got[0], "", 200, "", extra_ok=got[1:] == [200, 403])
                check(f"allow_file: {label} at startup logged one line", len(warnings()) == before + 1, str(warnings()))
                write(["fileuser@file.example"], [])  # becomes good later: picked up
                check(f"allow_file: a {label} startup file that turns valid later replaces the config lists",
                      await status(port, "fileuser@file.example") == 200 and await status(port, "owner@example.com") == 403)
        # no allow_file key: config lists, no file access
        async with running(base_config(up, "dev"), env) as (port, g):
            check("allow_file unset: config lists as before", await status(port, "owner@example.com") == 200
                  and await status(port, "fileuser@file.example") == 403)
        check("allow_file: no email appears in any allow_file log line", not any(
            s in l for l in warnings() for s in ("@", "file.example", "wide", "halfwritten")))


async def test_clerk(up, api):
    print("clerk")
    cfg = base_config(up, "clerk", client_name="Acme Legal", contact="it@acme.example",
                      clerk={"publishable_key": CLERK_PK, "secret_key_env": "CK_SECRET", "jwt_key_env": "CK_JWT", "api_url": api.url})
    env = {"CK_SECRET": CLERK_SECRET, "CK_JWT": CLERK_PEM}
    try:
        gate.build_app(cfg, {"GATE_HERMES_TOKEN": HERMES})
        check("clerk: refuses to start without its secret key env var", False)
    except RuntimeError:
        refused("clerk: refuses to start without its secret key env var", 0, "", 0, "")
    async with running(cfg, env) as (port, g):
        auth = lambda tok: {"Authorization": f"Bearer {tok}", "Origin": ORIGIN}
        login = lambda tok, **kw: req(port, "POST", "/__gate/session", {**auth(tok), **kw})

        r = await req(port, "GET", "/x", {"Accept": "text/html,application/xhtml+xml"})
        refused("clerk: page request without session redirects to sign-in", r.status, r.headers.get("Location"), 302, "/__gate/sign-in")
        await expect_refused("clerk: API request without session", up, port, 401, "no_credential", headers={"Accept": "application/json"})
        await expect_refused("clerk: POST with Accept text/html is not redirected", up, port, 401, "no_credential",
                             method="POST", headers={"Accept": "text/html"})
        r = await req(port, "GET", "/__gate/sign-in")
        check("clerk: sign-in page served without auth, names the frontend host decoded from the key",
              r.status == 200 and CLERK_FRONTEND in r.text and CLERK_PK in r.text and "mountSignIn" in r.text)
        def clerk_csp(v):
            return (v.startswith("default-src 'none'; script-src 'nonce-") and f"https://{CLERK_FRONTEND}" in v
                    and "unsafe-inline'; img" in v and "'unsafe-eval'" not in v and "script-src 'unsafe-inline'" not in v)
        nonce = re.search(r"nonce-([\w-]+)", r.headers.get("Content-Security-Policy", ""))
        page("clerk sign-in page: heading, sentence, own CSP, nonce on the script", r, 200, "Acme Legal", "Sign in to continue to Acme Legal",
             "mountSignIn", "This account doesn't have access. Ask ", "it@acme.example", csp=clerk_csp, kind="ok",
             no=["Sign-in refused ("])
        page("clerk sign-in page: 403 message names the signed-in account (Clerk.user), set with textContent only", r, 200,
             "Clerk.user.primaryEmailAddress.emailAddress", "\"You're signed in as \" + who + \", but this account doesn't have access to \" + CLIENT",
             '". Ask " + CONTACT + " to add you."', 'CLIENT = "Acme Legal"', "msg.textContent = text", "a.href = '/__gate/sign-out'",
             csp=clerk_csp, kind="ok", no=["innerHTML", "document.write", "insertAdjacentHTML"])
        check("clerk sign-in page: the CSP nonce is the one on the inline script", nonce and f'<script nonce="{nonce[1]}">' in r.text)
        await expect_refused("clerk: forged cookie", up, port, 401, "unknown_session", headers={"Cookie": "factory_gate=forged"})

        now = int(time.time())
        r = await req(port, "POST", "/__gate/session", {"Origin": ORIGIN})
        refused("clerk: login without a token", r.status, r.text, 401, "no_credential")
        for label, tok, why in [
            ("login with wrong instance (signed by another key)", clerk_token(key=OTHER_KEY), None),
            ("login with expired token", clerk_token(exp=now - 120, nbf=now - 200, iat=now - 200), None),
            ("login with wrong authorized party", clerk_token(azp="https://evil.example.com"), None),
            ("login with no authorized party", clerk_token(azp=None), None),
            ("login with garbage", "not.a.jwt", None),
            ("login token without sid", clerk_token(sid=None), "bad_claims"),
        ]:
            r = await login(tok)
            refused(label, r.status, r.text, 401, r.text, extra_ok="Set-Cookie" not in r.headers
                    and (why is None or r.text == why))
        r = await login(clerk_token(), **{"Origin": "https://evil.example.com"})
        refused("login from a foreign Origin", r.status, r.text, 403, "bad_origin")
        api.sessions["sess_9"] = ("user_1", "revoked")
        r = await login(clerk_token(sid="sess_9"))
        refused("login with a revoked Clerk session", r.status, r.text, 401, "session_inactive")
        r = await login(clerk_token(sid="sess_2", sub="user_2"))
        refused("login by a user who is not allow-listed", r.status, r.text, 403, "not_allowed", "Set-Cookie" not in r.headers)
        check("... the refused account's email is in neither the response nor any log line (only ClerkJS in the browser knows it)",
              "stranger@evil.example" not in r.text and not any("stranger@evil.example" in l for l in LOGS))
        r = await login(clerk_token(sid="sess_1", sub="user_2"))
        refused("login where the session belongs to another user", r.status, r.text, 401, "session_inactive")

        r = await login(clerk_token())
        cookie = SimpleCookie()
        cookie.load(r.headers.get("Set-Cookie", ""))
        gid = cookie["factory_gate"].value if "factory_gate" in cookie else ""
        morsel = cookie.get("factory_gate")
        check("login ok: 200, cookie factory_gate is HttpOnly, Secure, SameSite=Lax, Path=/",
              r.status == 200 and morsel and morsel["httponly"] and morsel["secure"]
              and morsel["samesite"] == "Lax" and morsel["path"] == "/" and len(gid) >= 43, f"{r.status} {r.headers.get('Set-Cookie')}")
        BROWSER_SECRETS.extend([gid, clerk_token()])
        check("login used the fake API with the secret key (SDK server_url override)",
              api.auth_seen and set(api.auth_seen) == {f"Bearer {CLERK_SECRET}"}, str(set(api.auth_seen)))

        h = {"Cookie": f"factory_gate={gid}; theme=dark; __session=sess-jwt; __client_uat=123", "Origin": ORIGIN,
             "Authorization": "Bearer BROWSERBEARER"}
        before = api.session_hits
        for _ in range(3):
            r = await req(port, "GET", "/echo?secret=abc123", h)
        check("session cookie: reaches upstream (email lower-cased, allow-listed)", r.status == 200, f"{r.status} {r.text}")
        common_upstream_checks("clerk", up, expect_cookie="theme=dark")
        check("Clerk session is re-checked at most every 30 s (no API call per request)", api.session_hits == before)

        # another user in an allowed domain
        r = await login(clerk_token(sid="sess_3", sub="user_3"))
        check("login by a user in allowed_domains: ok", r.status == 200)

        # websocket with cookie, then revocation closes it
        await ws_refused("clerk: websocket without session", port, {"Origin": ORIGIN}, 401)
        gate.WS_CHECK_SECONDS = 0.3
        ws = await ws_open(port, {"Cookie": f"factory_gate={gid}", "Origin": ORIGIN})
        await ws.send_str("yo")
        check("clerk: websocket relayed", (await ws.receive(timeout=3)).data == "echo:yo")
        gate.CLERK_RECHECK_SECONDS = 0.1
        api.sessions["sess_1"] = ("user_1", "revoked")
        t0 = time.monotonic()
        m = await ws.receive(timeout=5)
        check("clerk: websocket closed once the Clerk session is revoked (sessions.get status != active)",
              m.type == aiohttp.WSMsgType.CLOSE and ws.close_code == 1008 and time.monotonic() - t0 < 2, f"{m.type}")
        await asyncio.sleep(0.2)
        r = await expect_refused("clerk: revoked session refused on the next request", up, port, 401, "unknown_session", headers=h)
        gate.CLERK_RECHECK_SECONDS = 30
        gate.WS_CHECK_SECONDS = 30

        # recheck at the 30 s boundary on plain requests
        r = await login(clerk_token(sid="sess_3", sub="user_3"))
        cookie = SimpleCookie()
        cookie.load(r.headers["Set-Cookie"])
        gid3 = cookie["factory_gate"].value
        BROWSER_SECRETS.append(gid3)
        gate.CLERK_RECHECK_SECONDS = 0.1
        api.sessions["sess_3"] = ("user_3", "revoked")
        await asyncio.sleep(0.2)
        await expect_refused("clerk: revoked session refused on a plain request", up, port, 401, "session_inactive",
                             headers={"Cookie": f"factory_gate={gid3}"})
        gate.CLERK_RECHECK_SECONDS = 30

        # _check hands back the session dict (or None); no KeyError path
        gate.CLERK_RECHECK_SECONDS = 30
        api.sessions["sess_4"] = ("user_3", "active")
        r = await login(clerk_token(sid="sess_4", sub="user_3"))
        ck = SimpleCookie()
        ck.load(r.headers["Set-Cookie"])
        gid4 = ck["factory_gate"].value
        BROWSER_SECRETS.append(gid4)
        got = await g.adapter._check(gid4)
        check("clerk _check returns the session dict for a live session and None otherwise",
              isinstance(got, dict) and got["email"] == "bob@corp.example" and await g.adapter._check("nope") is None
              and await g.adapter._check(gid4, force=True) is got)

        # sign-out
        r = await req(port, "GET", "/echo", {"Cookie": f"factory_gate={gid4}"})
        check("clerk: session works before sign-out", r.status == 200)
        r = await req(port, "GET", "/__gate/sign-out", {**HTML, "Cookie": f"factory_gate={gid4}", **HTML})
        page("clerk sign-out page: signs out in ClerkJS, says so, links back to sign-in", r, 200, "Clerk.signOut()", "You're signed out",
             "Sign in again", 'href="/__gate/sign-in"', csp=clerk_csp, kind="ok")
        page("clerk sign-out page: heading says \"Signing out…\" while working", r, 200, "<h1>Signing out…</h1>", csp=clerk_csp, kind="ok")
        fin = re.search(r"function finish\(\) \{(.*?)\n\}", r.text, re.S)
        check("clerk sign-out page: finish() sets the h1 (and title) and the message from the same text",
              fin and 'const t = "You\'re signed out"' in fin[1] and "h1.textContent = t" in fin[1] and "document.title = t" in fin[1]
              and "msg.textContent = t + '.'" in fin[1] and "h1 = document.querySelector('h1')" in r.text, str(fin and fin[1]))
        check("clerk sign-out page: finish() also runs when ClerkJS fails to load", "}, finish);" in r.text)
        check("clerk sign-out page: #msg is a polite live region (role=status, not alert)",
              '<p id="msg" role="status">' in r.text and 'id="msg" role="alert"' not in r.text)
        ck = SimpleCookie()
        ck.load(r.headers.get("Set-Cookie", ""))
        m = ck.get("factory_gate")
        check("clerk sign-out: factory_gate cookie expired", m is not None and m.value == "" and (m["max-age"] == "0" or "1970" in m["expires"]),
              str(r.headers.get("Set-Cookie")))
        await expect_refused("clerk: the gate session is gone server-side after sign-out", up, port, 401, "unknown_session",
                             headers={"Cookie": f"factory_gate={gid4}"})
        r = await req(port, "GET", "/__gate/sign-out", HTML)
        check("clerk sign-out is idempotent: no cookie, no session, still 200", r.status == 200 and "signed out" in r.text)
        r = await req(port, "GET", "/__gate/sign-out", {**HTML, "Cookie": f"factory_gate={gid4}"})
        check("clerk sign-out again with the dead cookie: 200", r.status == 200)
        await expect_refused("clerk: POST /__gate/sign-out is not the sign-out route", up, port, 401, "no_credential", method="POST")
        # a signed-in person who is no longer on the allow-list: page with sign-out link, and sign-out still works for them
        g.adapter.sessions["gone-sess"] = {"email": "gone@evil.example", "sid": "sess_1", "uid": "user_1",
                                           "expires_at": time.time() + 600, "checked_at": time.time()}
        r = await req(port, "GET", "/echo", {"Cookie": "factory_gate=gone-sess", **HTML})
        page("clerk page: signed in but not on the allow-list", r, 403,
             "You're signed in as gone@evil.example, but this account doesn't have access to Acme Legal. Ask it@acme.example to add you.",
             'href="/__gate/sign-out"')
        r = await req(port, "GET", "/__gate/sign-out", {**HTML, "Cookie": "factory_gate=gone-sess"})
        check("clerk sign-out is not subject to the allow-list", r.status == 200 and "gone-sess" not in g.adapter.sessions)
        r = await req(port, "GET", "/echo", {"Cookie": "factory_gate=forged", "Accept": "application/json"})
        refused("clerk API request keeps the short body (no page)", r.status, r.text, 401, "unknown_session")

    cfg["client_name"], cfg["contact"] = EVIL_NAME, "</script><b>x</b>"
    async with running(cfg, env) as (port, g):
        r = await req(port, "GET", "/__gate/sign-in")
        page("clerk sign-in page: hostile client_name and contact are escaped (HTML and JS)", r, 200,
             f"Sign in to continue to {EVIL_NAME}", csp=clerk_csp, kind="ok",
             no=["<script>alert(1)", "</script><b>"])
        check("... contact only appears JS-escaped", "\\u003c/script\\u003e" in r.text)
        r = await req(port, "GET", "/__gate/sign-out", HTML)
        check("clerk sign-out page does not echo client_name or contact", "alert(1)" not in r.text and "<b>" not in r.text)


MTOKEN, MKEY = "mtok-Zx81QqLw", "mkey-Vb42RtYu"
MENV = {"FACTORY_ALLOW_DEV_AUTH": "1", "GATE_MODEL_TOKEN": MTOKEN, "TEST_MODEL_KEY": MKEY}


async def mraw(port, method, path, token=True, extra=b""):
    """A request line sent as-is (an HTTP client would tidy '..' and '//'): (status, body)."""
    auth = f"Authorization: Bearer {MTOKEN}\r\n" if token else ""
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: 0\r\n".encode() + extra + b"Connection: close\r\n\r\n")
    await w.drain()
    data = await asyncio.wait_for(r.read(), 5)
    w.close()
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body.decode()


async def test_model(up, mup):
    print("model relay")
    def mcfg(header, upstream=None):
        return base_config(up, "dev", model={"upstream": upstream or f"http://127.0.0.1:{mup.port}/base", "key_env": "TEST_MODEL_KEY",
                                             "header": header, "port": 0})
    positions = {"Authorization": f"Bearer {MTOKEN}", "x-api-key": MTOKEN, "x-goog-api-key": MTOKEN, "api-key": MTOKEN}
    decoys = {"Authorization": "Bearer DECOY-a", "x-api-key": "DECOY-b", "x-goog-api-key": "DECOY-c", "api-key": "DECOY-d"}
    async with running(mcfg("x-api-key"), MENV) as (port, g):
        mp = g.model_port
        check("model: the relay listens on its own port, not 8080", mp and mp != port)
        for pos in [*positions, "query key"]:
            h = {k: v for k, v in decoys.items() if k != pos}  # the other positions carry junk that must be dropped too
            q = "?a=1&b=two&key=" + MTOKEN if pos == "query key" else "?a=1&b=two"
            if pos != "query key":
                h[pos] = positions[pos]
            h["Cookie"] = "sess=1"
            n = len(mup.records)
            r = await req(mp, "POST", "/v1/chat/completions" + q, {**h, "Content-Type": "application/json"}, data=b'{"m":1}')
            rec = mup.records[-1] if len(mup.records) == n + 1 else {"headers": {}, "query": "", "body": b"", "path": ""}
            check(f"model: token in {pos} -> 200 from upstream", r.status == 200 and len(mup.records) == n + 1, r.text)
            check(f"model: {pos}: upstream gets the real key in x-api-key, path under the upstream path",
                  rec["headers"].get("x-api-key") == MKEY and rec["path"] == "/base/v1/chat/completions")
            blob = json.dumps([rec["headers"], rec["query"]]) + rec["body"].decode()
            check(f"model: {pos}: upstream never sees the token or any incoming credential, cookie or Host",
                  MTOKEN not in blob and "DECOY" not in blob and "authorization" not in rec["headers"]
                  and "x-goog-api-key" not in rec["headers"] and "api-key" not in rec["headers"]
                  and "cookie" not in rec["headers"] and rec["headers"].get("host") != "127.0.0.1:0"
                  and rec["headers"].get("host") == f"127.0.0.1:{mup.port}")
            check(f"model: {pos}: query keeps a and b, loses key", rec["query"] == "a=1&b=two", rec["query"])
            check(f"model: {pos}: body passes through", rec["body"] == b'{"m":1}')
        for path in ("/chat/completions", "/completions", "/embeddings", "/responses", "/messages", "/v1/messages/count_tokens",
                     "/models", "/v1/models/gpt-4o", "/models/gemini-1.5-pro:generateContent", "/v1/models/a/b"):
            n = len(mup.records)
            r = await req(mp, "GET", path, positions)
            check(f"model: allowed path {path}", r.status == 200 and len(mup.records) == n + 1, r.text)
        await mraw(mp, "GET", "/models")
        check("model: Accept-Encoding defaults to identity", mup.records[-1]["headers"].get("accept-encoding") == "identity")
        # streamed SSE comes through chunked and intact
        r = await req(mp, "POST", "/v1/chat/completions?stream=1", {"x-api-key": MTOKEN})
        check("model: SSE response is streamed (chunked) and intact",
              r.text == "data: 0\n\ndata: 1\n\ndata: 2\n\n" and r.headers.get("Transfer-Encoding") == "chunked", r.text)
        # refusals: nothing reaches the upstream
        n = len(mup.records)
        for label, h, q in (("no token", {}, ""), ("wrong token", {"Authorization": "Bearer " + MTOKEN + "x"}, ""),
                            ("token prefix", {"x-api-key": MTOKEN[:-1]}, ""), ("empty token", {"x-api-key": ""}, ""),
                            ("wrong query key", {}, "?key=nope"), ("non-ASCII query key", {}, "?key=%C3%A9"),
                            ("token in the wrong scheme", {"Authorization": "Basic " + MTOKEN}, ""),
                            ("Hermes token is not the model token", {"Authorization": f"Bearer {HERMES}"}, ""),
                            ("real key is not the token", {"x-api-key": MKEY}, "")):
            r = await req(mp, "POST", "/chat/completions" + q, h)
            refused(f"model: {label}", r.status, r.text, 401, "bad_model_token")
        for m in ("PUT", "DELETE", "PATCH", "HEAD"):
            r = await req(mp, m, "/chat/completions", positions)
            check(f"model: {m} -> 405", r.status == 405 and (m == "HEAD" or r.text == "method_not_allowed"), str(r.status))
        for path in ("/admin", "/v1/files", "/models/../x", "//chat/completions", "/chat%2fcompletions", "/v1/v1/chat/completions",
                     "/chat/completions/", "/v1/models/", "/v1/models//x", "/models/a%2e", "/v2/chat/completions", "/", "/__gate/health",
                     "/chat/completions/../../admin", "/messages/count_tokens/x", "/v1/models/a;b"):
            status, body = await mraw(mp, "POST", path)
            refused(f"model: path {path}", status, body, 403, "model_path_not_allowed")
        check("model: nothing refused ever reached the upstream", len(mup.records) == n)
        status, body = await mraw(mp, "PUT", "/chat/completions")
        refused("model: raw PUT -> 405", status, body, 405, "method_not_allowed")
        status, body = await mraw(mp, "POST", "/chat/completions", token=False, extra=b"x-api-key: \xff\r\n")
        refused("model: non-UTF-8 byte in x-api-key -> 401, not 500", status, body, 401, "bad_model_token")
        r = await req(mp, "POST", "/chat/completions?echo=1", {"x-api-key": MTOKEN})
        check("model: upstream echoing the key in response headers: those headers are dropped, others kept",
              r.status == 200 and not any(MKEY in v for v in r.headers.values()) and "X-Echo-Key" not in r.headers
              and r.headers.get("X-Other") == "fine", str(dict(r.headers).keys()))
        check("model: path in the log only if it is plain characters",
              "refused POST <invalid> 403 model_path_not_allowed" in LOGS and "refused POST /admin 403 model_path_not_allowed" in LOGS)
        # not on :8080
        n = len(mup.records)
        r = await req(port, "POST", "/chat/completions", {"Authorization": f"Bearer {MTOKEN}"})
        refused("model: POST /chat/completions on :8080 goes through normal auth, not the relay", r.status, r.text, 401, "no_credential")
        r = await req(port, "POST", "/chat/completions", {"x-api-key": MTOKEN, "X-Factory-Dev-User": "owner@example.com"})
        check("model: on :8080 even a signed-in request is just proxied to Hermes", len(mup.records) == n and r.status != 200, str(r.status))
        n, gate.MODEL_MAX_HELD = len(mup.records), 10
        r = await req(mp, "POST", "/chat/completions", {"x-api-key": MTOKEN}, data=b"x" * 11)
        refused("model: more bodies at one time than the gate may hold", r.status, r.text, 503, "busy", extra_ok=len(mup.records) == n)
        gate.MODEL_MAX_HELD = 256 * 1024 * 1024
        r = await req(mp, "POST", "/chat/completions", {"x-api-key": MTOKEN}, data=b"x" * 11)
        check("model: and the next one is fine, nothing is left counted", r.status == 200 and g.model_held == 0, f"{r.status} {g.model_held}")
        # a call that never begins to answer is made once more; only a streamed one, and only once
        stream, gate.MODEL_FIRST_SECONDS = b'{"model":"m", "stream": true}', (0.3, 0.3)
        for label, stalls, body, status, calls in (("stalls once: the retry answers", 1, stream, 200, 2), ("stalls twice: 504, no third call", 2, stream, 504, 2)):
            n, mup.stall = len(mup.records), stalls
            r = await req(mp, "POST", "/chat/completions?stream=1", {"x-api-key": MTOKEN}, data=body)
            check(f"model: {label}", r.status == status and len(mup.records) == n + calls and all(x["body"] == body for x in mup.records[n:])
                  and (status != 200 or r.text == "data: 0\n\ndata: 1\n\ndata: 2\n\n"), f"{r.status} {len(mup.records) - n} {r.text}")
        n, mup.stall = len(mup.records), 1
        slow = asyncio.create_task(req(mp, "POST", "/chat/completions", {"x-api-key": MTOKEN}, data=b'{"stream": false}'))
        done, _ = await asyncio.wait([slow], timeout=1)
        check("model: a whole (not streamed) answer may take longer and is never asked twice", not done and len(mup.records) == n + 1)
        slow.cancel()
        mup.stall, mup.slow, gate.MODEL_FIRST_SECONDS = 1, 1.0, (0.3, 20)
        r = await req(mp, "POST", "/chat/completions?stream=1", {"x-api-key": MTOKEN}, data=stream)
        check("model: the second try may be slow (a model that thinks) and still gets through", r.status == 200 and r.text.startswith("data: 0"), str(r.status))
        mup.stall, mup.slow, gate.MODEL_FIRST_SECONDS = 0, 0, (45, 240)
    # upstream down -> 502; the starting page is never used
    async with running(mcfg("authorization", f"http://127.0.0.1:{free_port()}"), MENV) as (port, g):
        r = await req(g.model_port, "GET", "/models", {"Authorization": f"Bearer {MTOKEN}", **HTML})
        refused("model: upstream down -> 502 upstream_error even for Accept: text/html", r.status, r.text, 502, "upstream_error")
    async with running(mcfg("authorization"), MENV) as (port, g):
        await req(g.model_port, "POST", "/chat/completions", {"x-api-key": MTOKEN})
        h = mup.records[-1]["headers"]
        check("model: header authorization -> Bearer <key>, no x-api-key", h.get("authorization") == f"Bearer {MKEY}" and "x-api-key" not in h)
    for label, env, cfg in (("no GATE_MODEL_TOKEN", {k: v for k, v in MENV.items() if k != "GATE_MODEL_TOKEN"}, mcfg("x-api-key")),
                            ("empty GATE_MODEL_TOKEN", {**MENV, "GATE_MODEL_TOKEN": ""}, mcfg("x-api-key")),
                            ("key env missing", {k: v for k, v in MENV.items() if k != "TEST_MODEL_KEY"}, mcfg("x-api-key")),
                            ("bad header value", MENV, mcfg("x-goog-api-key"))):
        try:
            gate.build_app(cfg, {"GATE_HERMES_TOKEN": HERMES, **env})
            check(f"model: gate refuses to start: {label}", False, "started")
        except RuntimeError as e:
            want = {"no GATE_MODEL_TOKEN": "GATE_MODEL_TOKEN", "empty GATE_MODEL_TOKEN": "GATE_MODEL_TOKEN",
                    "key env missing": "TEST_MODEL_KEY", "bad header value": "model.header"}[label]
            check(f"model: gate refuses to start: {label} (names {want}, no secret)", want in str(e) and MTOKEN not in str(e) and MKEY not in str(e), str(e))
    async with running(base_config(up, "dev"), {"FACTORY_ALLOW_DEV_AUTH": "1"}) as (port, g):
        check("model: without the config key there is no relay", not g.model and not hasattr(g, "model_port"))


# ---------------------------------------------------------------- LibreChat behind the gate

class FakeChat:
    """Stands in for LibreChat: its OpenID client (strict: TLS verified, PKCE, signature, nonce-free code flow) and its cookies."""

    def __init__(self):
        self.records, self.g, self.tls, self.issued = [], None, None, {}
        self.alive, self.broken = None, False  # alive: the session tokens that still work; None = do not look

    async def internal(self, method, path, **kw):
        async with SESSION.request(method, f"https://127.0.0.1:{self.g.oidc_port}{path}", ssl=self.tls, server_hostname="gate-x", **kw) as r:
            return r.status, json.loads(await r.read()) if r.content_type == "application/json" else await r.text()

    async def any(self, request):
        self.records.append({"path": request.path_qs, "headers": {k.lower(): v for k, v in request.headers.items()}})
        if request.path == "/oauth/openid":
            self.verifier = "v" * 64
            challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
            url = URL(ORIGIN + "/__gate/oidc/authorize").with_query(client_id="librechat", redirect_uri=ORIGIN + "/oauth/openid/callback", state="st1",
                                                                    response_type="code", scope="openid email", code_challenge=challenge, code_challenge_method="S256")
            return web.Response(status=302, headers={"Location": str(url), "Set-Cookie": "connect.sid=sid1; Path=/; HttpOnly"})
        if request.path == "/oauth/openid/callback":
            status, got = await self.internal("POST", "/token", auth=aiohttp.BasicAuth("librechat", OIDC_SECRET), data={
                "grant_type": "authorization_code", "code": request.query["code"], "redirect_uri": ORIGIN + "/oauth/openid/callback", "code_verifier": self.verifier})
            if status != 200:
                return web.Response(status=403, text=json.dumps(got))
            _, keys = await self.internal("GET", "/jwks")
            who = jwt.decode(got["id_token"], jwt.PyJWK(keys["keys"][0]).key, algorithms=["RS256"], audience="librechat", issuer=self.g.oidc.issuer)
            self.issued = {"who": who, "userinfo": await self.internal("GET", "/userinfo", headers={"Authorization": "Bearer " + got["access_token"]})}
            resp = web.Response(status=302, headers={"Location": ORIGIN})
            resp.headers.add("Set-Cookie", "refreshToken=RT-" + who["email"] + "; Path=/; HttpOnly; Secure; SameSite=Strict")
            resp.headers.add("Set-Cookie", "session_hint=h1; Path=/")
            return resp
        if request.path == "/api/auth/refresh" and self.alive is not None:  # as the real one: a session token works once
            await asyncio.sleep(0.05)
            sent = next((c.strip().partition("=")[2] for c in request.headers.get("Cookie", "").split(";") if c.strip().startswith("refreshToken=")), "")
            if self.broken:
                return web.Response(status=503, text="starting")
            if sent not in self.alive:
                return web.Response(status=401, text="Refresh token expired or not found for this user")
            self.alive.remove(sent)
            self.alive.add(sent + "+")
            return web.json_response({"token": "for " + sent}, headers={"Set-Cookie": f"refreshToken={sent}+; Path=/; HttpOnly"})
        return web.Response(text="<html>chat</html>", content_type="text/html") if request.path in ("/", "/c/new", "/login") else web.json_response({"ok": True})

    async def start(self):
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self.any)
        self.server = TestServer(app)
        await self.server.start_server()
        self.port = self.server.port


OIDC_SECRET = "oidc-client-secret-51ab"


async def test_chat(api):
    print("LibreChat behind the gate")
    chat, pem = FakeChat(), oidc.new_pem("gate-x")
    await chat.start()
    chat.tls = ssl.create_default_context(cadata=pem[pem.index("-----BEGIN CERTIFICATE"):])
    env = {"FACTORY_ALLOW_DEV_AUTH": "1", "GATE_OIDC_PEM": pem, "GATE_OIDC_SECRET": OIDC_SECRET}
    cfg = base_config(chat, "dev", app="librechat", oidc={"host": "gate-x", "port": 0}, lockdown=True)
    nav = {"Accept": "text/html"}
    owner, kate = {"X-Factory-Dev-User": "Owner@example.com"}, {"X-Factory-Dev-User": "kate@example.com"}
    async with running(cfg, env) as (port, g):
        chat.g = g

        async def sign_in(who):
            """What a browser does from the first click: returns (cookies by name, number of redirects)."""
            jar, path, hops = {}, "/", 0
            while True:
                r = await req(port, "GET", path, {**nav, **who, "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())})
                for line in r.headers.getall("Set-Cookie", []):
                    name, _, value = line.split(";")[0].partition("=")
                    jar[name] = value
                if r.status != 302:
                    return jar, hops, r
                path, hops = r.headers["Location"].removeprefix(ORIGIN) or "/", hops + 1

        jar, hops, r = await sign_in(owner)
        check("chat: opening the address ends signed in, with no page to click on", r.status == 200 and "chat" in r.text and hops == 4, f"{r.status} {hops} {r.text}")
        who = chat.issued["who"]
        check("chat: LibreChat is told exactly who passed the gate", who["email"] == "owner@example.com" and who["email_verified"] is True and who["name"] == "Owner"
              and chat.issued["userinfo"][1]["sub"] == who["sub"])
        prefix = gate.cookie_prefix("owner@example.com", OIDC_SECRET)
        check("chat: its cookies carry the person's prefix in the browser", set(jar) == {prefix + "connect.sid", prefix + "refreshToken", "session_hint"}, str(set(jar)))
        seen = chat.records[-1]["headers"]
        check("chat: LibreChat gets them back under their own names, and knows it is https",
              "refreshToken=RT-owner@example.com" in seen["cookie"] and prefix not in seen["cookie"] and seen["x-forwarded-proto"] == "https")
        check("chat: pages may not call other sites (second policy beside LibreChat's own)",
              any("connect-src 'self' blob: data:;" in v and "img-src 'self' data: blob:;" in v for v in r.headers.getall("Content-Security-Policy")))
        cookie = "; ".join(f"{k}={v}" for k, v in jar.items())
        app_token = lambda email: "Bearer " + jwt.encode({"id": "1", "email": email}, "only-the-app-knows-this-secret-0123456789", algorithm="HS256")
        for label, sent in (("a colleague's token", app_token("lee@example.com")), ("a token that names nobody", "Bearer " + jwt.encode({"id": "1"}, "x" * 32, algorithm="HS256")),
                            ("no token at all", "Bearer LC-OWN-TOKEN"), ("another scheme", "Basic " + app_token("owner@example.com")[7:])):
            r = await req(port, "GET", "/api/convos", {**owner, "Cookie": cookie, "Authorization": sent})
            check(f"chat: {label} is dropped, the request goes on without it", r.status == 200 and "authorization" not in chat.records[-1]["headers"])
        own = app_token("Owner@example.com")
        r = await req(port, "POST", "/api/auth/refresh", {**owner, "Cookie": cookie, "Origin": ORIGIN, "Authorization": own, "X-Forwarded-For": "6.6.6.6"})
        seen = chat.records[-1]["headers"]
        check("chat: the app's own token passes, a faked address does not", r.status == 200 and seen["authorization"] == own and "6.6.6.6" not in seen["x-forwarded-for"]
              and "x-factory-dev-user" not in seen)
        check("chat: LibreChat sees one made-up address per person, so its limits count people", seen["x-forwarded-for"].startswith("10.")
              and seen["x-forwarded-for"] == gate.person_address("owner@example.com") != gate.person_address("kate@example.com"))
        # several tabs renew the session in the same moment: LibreChat's token works once, so the gate asks once and gives every tab that answer
        def cookie_for(email, value):
            p = gate.cookie_prefix(email, OIDC_SECRET)
            return f"{p}refreshToken={gate._cookie_mac(p, 'refreshToken', value, OIDC_SECRET)}.{value}"

        async def renew(who, email, value):
            return await req(port, "POST", "/api/auth/refresh", {**who, "Cookie": cookie_for(email, value), "Origin": ORIGIN})
        chat.alive, n = {"A", "K"}, len(chat.records)
        got = await asyncio.gather(*(renew(owner, "owner@example.com", "A") for _ in range(6)), renew(kate, "kate@example.com", "K"))
        check("chat: six tabs that renew at once all stay signed in", [r.status for r in got] == [200] * 7 and len(chat.records) == n + 2, str([r.status for r in got]))
        check("chat: every tab gets the one new session cookie, signed for this person",
              {r.headers.getall("Set-Cookie")[0].split(";")[0] for r in got[:6]} == {cookie_for("owner@example.com", "A+")} and all("for A" in r.text for r in got[:6]))
        check("chat: a colleague who renews in the same moment gets only the own answer",
              got[6].headers.getall("Set-Cookie")[0].startswith(cookie_for("kate@example.com", "K+")) and "for K" in got[6].text)
        check("chat: the new token is asked for by itself", (await renew(owner, "owner@example.com", "A+")).status == 200 and len(chat.records) == n + 3)
        with mock.patch.object(gate, "RENEW_SECONDS", 0):
            await renew(owner, "owner@example.com", "A++")
            check("chat: later the used-up token is refused again", (await renew(owner, "owner@example.com", "A++")).status == 401)
        chat.alive, chat.broken = {"B"}, True
        first = await renew(owner, "owner@example.com", "B")
        chat.broken = False
        check("chat: an answer of a LibreChat that is still starting is not kept", first.status == 503 and (await renew(owner, "owner@example.com", "B")).status == 200)
        chat.alive = None
        # a colleague copies the session cookie out of a shared browser and stores it under the own name, or plants the own one
        kp = gate.cookie_prefix("kate@example.com", OIDC_SECRET)
        for label, who, stolen in (("a copied session cookie is worth nothing under another name", kate, cookie.replace(prefix, kp)),
                                   ("a cookie with a changed value is dropped", owner, cookie.replace("RT-owner", "RT-kate")),
                                   ("an unsigned cookie is dropped", owner, prefix + "refreshToken=RT-owner@example.com")):
            await req(port, "GET", "/api/convos", {**who, "Cookie": stolen})
            check(f"chat: {label}", "refreshToken" not in chat.records[-1]["headers"].get("cookie", ""), chat.records[-1]["headers"].get("cookie", ""))
        # the next person on the same browser
        n = len(chat.records)
        r = await req(port, "GET", "/", {**nav, **kate, "Cookie": cookie})
        check("chat: another person on the same browser never gets the first one's session", r.status == 302 and r.headers["Location"] == "/oauth/openid" and len(chat.records) == n)
        check("chat: and the first one's cookies are removed from the browser", any(v.startswith(prefix + "refreshToken=") and "Max-Age=0" in v for v in r.headers.getall("Set-Cookie", [])))
        await req(port, "GET", "/api/convos", {**kate, "Cookie": cookie})
        check("chat: nor are those cookies sent on with their API calls", "cookie" not in chat.records[-1]["headers"])
        r = await req(port, "GET", "/login?redirect=false&error=auth_failed", {**nav, **owner})
        check("chat: LibreChat's 'login failed' page is shown, not a redirect loop", r.status == 200)

        for method, path in (("GET", "/api/admin/users"), ("POST", "/api/auth/login"), ("POST", "/api/auth/register"), ("POST", "/api/auth/requestPasswordReset"),
                             ("POST", "/api/auth/2fa/enable"), ("DELETE", "/api/user/delete"), ("PUT", "/api/keys"), ("GET", "/api/api-keys"), ("POST", "/api/share/x"),
                             ("GET", "/api/%61dmin/users"), ("GET", "/API/Admin/users"), ("POST", "/api/mcp/servers"), ("POST", "/api/schedules"), ("GET", "/metrics")):
            await expect_refused(f"chat: {method} {path}", chat, port, 403, "locked_by_admin", path=path, method=method, headers=owner)
        for path in ("/api/config", "/api/endpoints", "/api/user", "/api/convos", "/api/roles/USER", "/api/agents/tools/web_search/auth", "/assets/x.js", "/sw.js"):
            r = await req(port, "GET", path, owner)
            check(f"chat: GET {path} reaches LibreChat (the page needs it)", r.status == 200, str(r.status))
        for path in ("/api/keys/openAI%2f..%2f..%2fconvos", "/api/x%2f%252e%252e/convos"):
            await expect_refused(f"chat: a path with .. in it ({path})", chat, port, 403, "bad_path", path=URL(path, encoded=True).raw_path, headers=owner)
        await expect_refused("chat: websocket", chat, port, 403, "locked_by_admin", path="/api/ws", headers={**owner, "Upgrade": "websocket"})
        await expect_refused("chat: no login", chat, port, 401, "no_credential", path="/api/convos")
        await expect_refused("chat: not on the list", chat, port, 403, "not_allowed", path="/api/convos", headers={"X-Factory-Dev-User": "x@evil.example"})

        # the OpenID provider itself
        good = {"client_id": "librechat", "redirect_uri": ORIGIN + "/oauth/openid/callback", "response_type": "code", "state": "s",
                "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(b"w" * 50).digest()).rstrip(b"=").decode(), "code_challenge_method": "S256"}
        authorize = lambda **over: "/__gate/oidc/authorize?" + str(URL("http://x").with_query({k: v for k, v in {**good, **over}.items() if v})).partition("?")[2]  # noqa: E731
        await expect_refused("oidc: a stranger gets no code", chat, port, 401, "no_credential", path=authorize())
        await expect_refused("oidc: someone off the list gets no code", chat, port, 403, "not_allowed", path=authorize(), headers={"X-Factory-Dev-User": "x@evil.example"})
        await expect_refused("oidc: redirect to another site", chat, port, 400, "bad_client", path=authorize(redirect_uri="https://evil.example/cb"), headers=owner)
        await expect_refused("oidc: another client", chat, port, 400, "bad_client", path=authorize(client_id="x"), headers=owner)
        for missing in ("state", "code_challenge", "code_challenge_method", "response_type"):
            await expect_refused(f"oidc: no {missing}", chat, port, 400, "bad_request", path=authorize(**{missing: None}), headers=owner)

        async def code():
            r = await req(port, "GET", authorize(), owner)
            return URL(r.headers["Location"]).query["code"]

        async def token(secret=OIDC_SECRET, **over):
            form = {"grant_type": "authorization_code", "redirect_uri": good["redirect_uri"], "code_verifier": "w" * 50, **over}
            status, body = await chat.internal("POST", "/token", auth=aiohttp.BasicAuth("librechat", secret), data=form)
            return status, body.get("error", "ok")

        c = await code()
        refused("oidc: wrong client secret", *await token("nope", code=c), 401, "invalid_client")
        check("oidc: a code works once", await token(code=c) == (200, "ok"))
        refused("oidc: the same code again", *await token(code=c), 400, "invalid_grant")
        refused("oidc: wrong PKCE verifier", *await token(code=await code(), code_verifier="x" * 50), 400, "invalid_grant")
        refused("oidc: made-up code", *await token(code="abc"), 400, "invalid_grant")
        await expect_refused("oidc: a huge nonce", chat, port, 400, "bad_request", path=authorize(nonce="n" * 300), headers=owner)
        for _ in range(oidc.CODES_EACH + 30):
            await req(port, "GET", authorize(), owner)
        check("oidc: one person cannot pile up codes", len(g.oidc.codes) <= oidc.CODES_EACH, str(len(g.oidc.codes)))
        c, real = await code(), g.oidc.now
        g.oidc.now = lambda: real() + oidc.CODE_SECONDS + 1
        refused("oidc: a code older than 60 s", *await token(code=c), 400, "invalid_grant")
        g.oidc.now = real
        refused("oidc: userinfo with a made-up token", *await chat.internal("GET", "/userinfo", headers={"Authorization": "Bearer x"}), 401, "invalid_token")
        n = len(chat.records)
        for path in ("/token", "/jwks", "/userinfo"):
            await req(port, "GET", path, owner)
        check("oidc: the token side is not on the public port (those paths are just LibreChat's)", len(chat.records) == n + 3)
    async with running(cfg, {**env, "GATE_OIDC_SECRET": "made-at-the-next-start"}) as (port, g):
        r = await req(port, "GET", "/", {**nav, **owner, "Cookie": cookie})
        check("chat: after a restart an old cookie leads to a silent sign-in, not to a login page", r.status == 302 and r.headers["Location"] == "/oauth/openid")
    # the same with Clerk in front: one Clerk sign-in, and no second login for LibreChat
    api.sessions["sess_1"] = ("user_1", "active")
    clerk = {"publishable_key": CLERK_PK, "secret_key_env": "CK_SECRET", "jwt_key_env": "CK_JWT", "api_url": api.url}
    async with running({**cfg, "provider": "clerk", "clerk": clerk}, {**env, "CK_SECRET": CLERK_SECRET, "CK_JWT": CLERK_PEM}) as (port, g):
        chat.g, n = g, len(chat.records)
        r = await req(port, "GET", "/", nav)
        refused("chat + Clerk: no session goes to the sign-in page, and LibreChat sees nothing", r.status, r.headers.get("Location"), 302, "/__gate/sign-in", len(chat.records) == n)
        await expect_refused("chat + Clerk: no session gets no OpenID code", chat, port, 401, "no_credential", path=authorize(), headers={"Accept": "application/json"})
        r = await req(port, "POST", "/__gate/session", {"Authorization": f"Bearer {clerk_token()}", "Origin": ORIGIN})
        session = r.headers["Set-Cookie"].split(";")[0]
        BROWSER_SECRETS.append(session.split("=", 1)[1])
        path, jar, hops = "/", [session], 0
        while (r := await req(port, "GET", path, {**nav, "Cookie": "; ".join(jar)})).status == 302:
            jar += [v.split(";")[0] for v in r.headers.getall("Set-Cookie", [])]
            path, hops = r.headers["Location"].removeprefix(ORIGIN) or "/", hops + 1
        check("chat + Clerk: after the one sign-in the chat opens, as the Clerk account", r.status == 200 and hops == 4 and chat.issued["who"]["email"] == "owner@example.com",
              f"{r.status} {hops}")
        check("chat + Clerk: the gate's session cookie never reaches LibreChat", not any("factory_gate" in x["headers"].get("cookie", "") for x in chat.records[n:]))
        r = await req(port, "GET", "/__gate/sign-out", {"Cookie": "; ".join(jar), "Accept": "image/avif,image/*"})
        check("chat + Clerk: a picture that points to the sign-out page signs nobody out", (await req(port, "GET", "/api/convos", {"Cookie": session})).status == 200)
        r = await req(port, "GET", "/__gate/sign-out", {**nav, "Cookie": "; ".join(jar)})
        gone = [v.split("=")[0] for v in r.headers.getall("Set-Cookie", []) if "Max-Age=0" in v]
        check("chat + Clerk: signing out removes LibreChat's cookies too", any(x.endswith(".refreshToken") for x in gone) and "factory_gate" in gone, str(gone))
        _, doc = await chat.internal("GET", "/.well-known/openid-configuration")
        check("chat + Clerk: signing out of LibreChat also signs out of Clerk", doc["end_session_endpoint"] == ORIGIN + "/__gate/sign-out")
    for missing in ("GATE_OIDC_PEM", "GATE_OIDC_SECRET"):
        try:
            gate.build_app(cfg, {k: v for k, v in env.items() if k != missing})
            check(f"chat: gate refuses to start without {missing}", False)
        except RuntimeError as e:
            check(f"chat: gate refuses to start without {missing}", missing in str(e) and "PRIVATE" not in str(e))
    await chat.server.close()


# ---------------------------------------------------------------- main

async def main():
    global SESSION, ECHO_PORT, ECHO6_PORT
    handler = Handler()
    logging.getLogger("gate").addHandler(handler)
    logging.getLogger("gate").setLevel(logging.INFO)
    SESSION = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), auto_decompress=False)
    echo_srv, ECHO_PORT = await start_tcp("echo", echo=True)
    echo6 = None
    try:
        echo6, ECHO6_PORT = await start_tcp("echo", echo=True, host="::1")
    except OSError:
        pass
    up, jwks, api, mup = Upstream(), JwksServer(), ClerkApi(), ModelUpstream()
    for s in (up, jwks, api, mup):
        await s.start()
    try:
        await test_cloudflare(up, jwks)
        await test_dev(up)
        await test_allow_file(up)
        await test_allow_rate(up)
        await test_upstream_limit(up)
        await test_lockdown(up)
        await test_clerk(up, api)
        await test_model(up, mup)
        await test_chat(api)

        print("leak checks")
        blob = json.dumps([{k: v for k, v in r.items() if k != "body"} for r in up.records])
        blob += json.dumps(up.plain)
        leaked = [s for s in BROWSER_SECRETS if s in blob]
        check("no browser credential (JWT, cookie, bearer, ?token=) ever reached the upstream", not leaked, str(len(leaked)))
        check("the Hermes token never appeared in anything sent to a browser", not any(HERMES in s for s in SEEN))
        check("the real model key never appeared in anything sent to a client", not any(MKEY in s for s in SEEN))
        log_text = "\n".join(LOGS)
        bad = [s for s in BROWSER_SECRETS + [HERMES, CLERK_SECRET, "abc123", "owner@example.com", "stranger", "Owner",
                                             "BROWSERTOKEN", "secret=", "kate", "\u212A", "<i>@evil", "it@acme", "CKSECRET",
                                             "fileuser", "newuser", "halfwritten", "wsuser", "back@file", MTOKEN, MKEY] if s in log_text]
        check("logs hold no credential, token, email or query string", not bad, str(bad))
        check("refusals were logged one line each in the expected shape",
              len(LOGS) > 20 and all(l.split(" ")[0] in ("refused", "egress", "clerk", "upstream", "allow_file") for l in LOGS))
        check("egress refusals log host:port only", all(l.count(" ") == 2 for l in LOGS if l.startswith("egress refused")))
        print("log sample:", " | ".join(LOGS[:3]))
    finally:
        await SESSION.close()
        for s in (up, jwks, api, mup):
            await s.server.close()
        echo_srv.close()
        if echo6:
            echo6.close()
    print(f"\n{passed} checks passed, {len(failures)} failed")
    if failures:
        print("FAILED:", *failures, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
