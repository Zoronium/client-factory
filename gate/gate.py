"""Per-client auth gate (SPEC.md, "Gate"): auth proxy on :8080 in front of Hermes, allow-list egress proxy on :3128,
and (only with config key "model") a plain-HTTP model-key relay on model.port (3129): swaps Hermes's random token for
the real model API key, GET/POST to an allow-listed set of model API paths only. Never served on :8080.

Config: env GATE_CONFIG (JSON, no secrets), GATE_HERMES_TOKEN, and for Clerk the env vars named in the config;
for "model" also GATE_MODEL_TOKEN and the env var named by model.key_env (the real key).
Config key "app": "librechat" = the app behind the gate is LibreChat, not Hermes: the gate signs each person in to their own account there as
its OpenID provider (oidc.py; config "oidc": {"host", "port"}, env GATE_OIDC_PEM and GATE_OIDC_SECRET); GATE_HERMES_TOKEN is then not used.
Optional config key allow_file: a JSON file {"allowed_emails": [...], "allowed_domains": [...]} that replaces the config's
allow-lists and is re-read when it changes (see AllowList).
Never log credentials, cookies, tokens, emails or query strings: log lines carry only method, path, status, reason code.
"""
import asyncio
import base64
import concurrent.futures
import dataclasses
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import posixpath
import re
import secrets
import sys
import time
import unicodedata
from typing import Any
from urllib.parse import unquote

import aiohttp
import jwt
from aiohttp import web
from multidict import CIMultiDict
from yarl import URL

import oidc

log = logging.getLogger("gate")

WS_CHECK_SECONDS = 30  # how often a relayed websocket asks the adapter whether the identity is still valid
CLERK_RECHECK_SECONDS = 30  # how often a gate session re-asks Clerk whether the Clerk session is active
CLERK_SESSION_TTL = 12 * 3600  # ponytail: hard cap on a gate session; the spec gives no lifetime
MAX_WS_MESSAGE = 16 * 1024 * 1024
JWKS_MIN_INTERVAL = 60  # at most one Cloudflare key-set download per this many seconds, whatever the tokens say
JWKS_TTL = 300  # a downloaded key set is trusted this long before the next (rate-limited) refresh
EGRESS_IDLE_SECONDS = 300  # an egress tunnel with no bytes either way for this long is closed
EGRESS_MAX = 64  # concurrent egress tunnels/requests (counted once the head is parsed and the target allowed); more get 503
EGRESS_PRE_FACTOR = 4  # ponytail: ceiling 4 x EGRESS_MAX sockets mid-head (each ~few KB); connections still waiting for their request head: at most this x EGRESS_MAX, extra sockets are closed unanswered
EGRESS_HEAD_SECONDS = 5  # a request head not complete by then is dropped
MODEL_FIRST_SECONDS = (45, 240)  # a streamed model call that has sent nothing after the first number is dropped and made once more, and that
# one may take up to the second: a model that thinks for long must still get its answer through
MODEL_MAX_BODY = 32 * 1024 * 1024
MODEL_MAX_HELD = 256 * 1024 * 1024  # all bodies held at one time (each is kept until answered, for the second try); more get 503
RENEW_SECONDS = 10  # LibreChat: the same person's same session token within this time gets the answer already given (see Gate._renew)
MODEL_PATH = re.compile(r"(/v1)?/(chat/completions|completions|embeddings|responses|messages(/count_tokens)?"
                        r"|models(/[A-Za-z0-9._:@-]+)*)")
MODEL_TOKEN_HEADERS = ("x-api-key", "x-goog-api-key", "api-key")
MODEL_DROP = {"host", "cookie", "authorization", *MODEL_TOKEN_HEADERS}  # + hop-by-hop and proxy-*; the real key is set after

# Lock-down (config "lockdown": true): the agent's admin APIs staff may not call. Matched on the decoded, normalised, lower-cased
# path at a segment boundary (/api/config, /api/config/raw; not /api/configs); the ones ending in a bare word are prefixes of a family.
LOCKED_PATHS = ("/api/config", "/api/env", "/api/credentials", "/api/providers", "/api/model/set", "/api/model/auxiliary", "/api/model/moa",
                "/api/dashboard/agent-plugins", "/api/dashboard/plugins", "/api/mcp", "/api/gateway", "/api/gateway-connections",
                "/api/hermes/update", "/api/ops", "/api/profiles", "/api/webhooks", "/api/messaging", "/api/local-models", "/api/cloud",
                "/api/skills/hub", "/api/skills/toggle", "/api/skills/lock", "/api/shared-metrics", "/api/tools", "/api/delegation", "/api/webapp-access", "/api/pairing",
                "/api/memory/reset", "/api/memory/provider", "/api/pty", "/api/desktop-plugins", "/api/ssh")
# LibreChat (config "app"), always refused: its admin pages, its own accounts and passwords (the gate is the only login), and everything
# that would let one person add tools, keys, links for outsiders or scheduled work.
CHAT_LOCKED_PATHS = ("/api/admin", "/api/auth/login", "/api/auth/register", "/api/auth/requestpasswordreset", "/api/auth/resetpassword", "/api/auth/2fa",
                     "/api/auth/passkey", "/api/user/delete", "/api/user/verify", "/api/user/plugins", "/api/keys", "/api/api-keys", "/api/actions",
                     "/api/assistants", "/api/share", "/api/code-environments", "/api/channels", "/api/insights", "/metrics")
CHAT_LOCKED_WRITES = ("/api/mcp", "/api/skills", "/api/schedules", "/api/permissions", "/api/roles", "/api/agents/tools", "/api/agents/v1",
                      "/api/agents/channels")  # reads stay open: the chat page asks for them while it loads
# On top of LibreChat's own headers (a browser obeys both): nothing in a reply, such as a picture address, can make a browser call another site.
CHAT_CSP = ("default-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data:; connect-src 'self' blob: data:; img-src 'self' data: blob:; "
            "frame-src 'self' blob: data:; form-action 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
CHAT_SHARED_COOKIES = {"session_hint"}  # read by LibreChat's own page script; holds no credential
LOCKED_FAMILIES = ("/api/hermes/update", "/api/profiles", "/api/webhooks", "/api/pairing")  # also /api/profiles-x, /api/pairing_codes ...
# Reads under a locked prefix the chat screen needs: without the first, the chat list says "Could not load chats" (seen in a browser).
OPEN_READS = {"/api/profiles/sessions/sidebar"}
LOCKED_METHODS = {"config.set", "model.save_key", "model.disconnect", "cli.exec", "connectors.policy.set", "connectors.connect",
                  "connectors.accounts.remove", "connectors.accounts.rename", "onboarding.start", "reload.mcp", "shared_metrics.set"}
LOCKED_METHOD_PREFIXES = ("plugins.", "mcp.", "profiles.", "vault.")
LOCKED_ERROR = {"code": -32001, "message": "locked by your administrator"}
# Slash commands that change settings, over the live websocket. Evidence (pinned Hermes image, /opt/hermes):
#  - tui_gateway/methods_tools.py:995 @method("command.dispatch") reads params name (lstrip "/", then _resolve_name, server.py:1944: aliases
#    to canonical); :1041 @method("slash.exec") reads params command, strip() + lstrip("/") + split(), so "/ model x" and "//model" run /model.
#  - tui_gateway/methods_prompt.py:859 prompt.submit (:1225 prompt.background, :1249 prompt.btw) take params text and do not interpret "/"
#    themselves (typed "/model x" is routed by the client to slash.exec); text starting "/" is refused here as defence in depth.
#  - tui_gateway/methods_complete.py:285 complete.slash only completes (harmless, left open).
#  - hermes_cli/commands.py:86 COMMAND_REGISTRY: names/aliases/categories (Configuration, Tools & Skills, Info); no admin_only flag exists there
#    (gateway/slash_access.py is per-platform user gating). tui_gateway/methods_slash.py:462-517 _SLASH_MIRRORS persist model, approvals,
#    personality, fast, reload mcp; methods_tools.py:1086 _SLASH_BUILTINS has memory/skills/moa/learn/backup.
# Kept open: new reset help clear retry undo title status stop queue steer btw bg compress resume history usage version whoami context
# diff copy image paste rollback approve deny, display toggles (skin statusbar timestamps verbose footer) and skill/quick commands.
LOCKED_SLASH = frozenset({
    "model", "provider", "providers", "config", "personality", "reasoning", "fast", "yolo", "approvals", "busy", "autoprune", "voice",
    "wake", "tools", "toolsets", "mcp", "skills", "plugins", "reload", "browser", "memory", "learn", "cron", "suggestions", "suggest",
    "blueprint", "bp", "curator", "kanban", "pet", "moa", "backup", "update", "restart", "pause", "login", "billing", "debug",
    "platforms", "sethome", "topic", "handoff", "profiles"})
SLASH_PROMPT_METHODS = {"prompt.submit", "prompt.background", "prompt.btw"}  # params.text

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te",
              "trailer", "transfer-encoding", "upgrade"}
# Cookies that are credentials of ours or of the auth vendors; never forwarded (compared lower-cased).
DROP_COOKIE_NAMES = {"factory_gate", "cf_authorization", "cf_appsession"}
DROP_COOKIE_PREFIXES = ("__session", "__client", "__clerk", "__refresh")
# Browser credentials (and per-hop leftovers) that must never reach Hermes. Host is re-set separately.
DROP_REQUEST = {"authorization", "x-hermes-session-token", "cf-access-jwt-assertion", "x-factory-dev-user",
                "cookie", "host", "expect", "sec-websocket-key", "sec-websocket-version",
                "sec-websocket-extensions", "sec-websocket-protocol"}


def _plain_path(path: str) -> str:
    """Percent-decoded (twice, so %2563 cannot hide a letter), slashes collapsed, dot segments resolved, lower-cased: as the app's router sees it."""
    for _ in range(2):
        path = unquote(path)
    p = posixpath.normpath("/" + path.replace("\\", "/")).lower()
    if p.startswith("//"):  # normpath keeps exactly two leading slashes
        p = "/" + p.lstrip("/")
    return p


def _under(p: str, prefixes) -> bool:
    return any(p == x or p.startswith(x + "/") for x in prefixes)


def chat_locked_path(path: str, method: str = "GET") -> bool:
    p = _plain_path(path)
    return _under(p, CHAT_LOCKED_PATHS) or (method not in ("GET", "HEAD") and _under(p, CHAT_LOCKED_WRITES))


def locked_path(path: str, method: str = "GET") -> bool:
    """True if a request path belongs to an admin API (see LOCKED_PATHS)."""
    p = _plain_path(path)
    if p in OPEN_READS and method in ("GET", "HEAD"):
        return False
    return any(p == x or p.startswith(x + "/") or (x in LOCKED_FAMILIES and p.startswith(x)) for x in LOCKED_PATHS)


def _slash_name(text: str, need_slash: bool) -> str:
    """The command name Hermes would run for text: NFKC (full-width slash and letters), invisible format characters dropped, leading
    whitespace and slashes skipped (as slash.exec does), first word, any @suffix cut, lower-cased. "" when need_slash and no leading slash."""
    t = "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf").lstrip()
    if need_slash and not t.startswith("/"):
        return ""
    t = re.sub(r"^[\s/]+", "", t)
    return (t.split(None, 1) or [""])[0].split("@")[0].lower()


def _locked_slash(c: dict) -> bool:
    m, p = c.get("method"), c.get("params")
    if not isinstance(m, str) or not isinstance(p, dict):
        return False
    m = m.strip().lower()
    if m in ("command.dispatch", "slash.exec"):
        return any(isinstance(p.get(k), str) and _slash_name(p[k], False) in LOCKED_SLASH for k in ("name", "command"))
    return m in SLASH_PROMPT_METHODS and isinstance(p.get("text"), str) and _slash_name(p["text"], True) in LOCKED_SLASH


def locked_call(frame) -> list | None:
    """For a browser-to-agent websocket frame (str or bytes): the JSON-RPC ids (None when absent) of every call in it when one is
    refused, or None to let it through. A batch with any refused call is refused as a whole. Non-JSON passes: the agent cannot read it either."""
    try:
        data = json.loads(frame)
    except (ValueError, UnicodeDecodeError):
        return None
    calls = [c for c in (data if isinstance(data, list) else [data]) if isinstance(c, dict)]
    if not any(isinstance(c.get("method"), str) and (c["method"].strip().lower() in LOCKED_METHODS
               or c["method"].strip().lower().startswith(LOCKED_METHOD_PREFIXES) or _locked_slash(c)) for c in calls):
        return None
    return [c.get("id") for c in calls]  # one refused call refuses the whole batch


@dataclasses.dataclass
class Identity:
    email: str
    expires_at: float | None = None  # unix seconds; None = no expiry
    ref: Any = None  # adapter's own handle (Clerk: the gate session id)


@dataclasses.dataclass
class Refusal:
    status: int  # 401 or 403
    reason: str  # short code, safe to log


ALLOW_FILE_MAX_BYTES = 1024 * 1024
ALLOW_FILE_RACY_SECONDS = 2  # a file modified this recently is re-read at the next check: mtime granularity can hide a rewrite
ALLOW_FILE_CHECK_SECONDS = 1  # ponytail: at most one stat (and so one re-read) per this many seconds; a change is seen within ~1-2 s


class AllowList:
    """allow(email) -> bool. The lists come from the config; with `allow_file` set, a valid file's lists replace them.

    The file ({"allowed_emails": [...], "allowed_domains": [...]}) is os.stat'ed at most once per ALLOW_FILE_CHECK_SECONDS
    (the stat and a re-read of a big file run on the event loop) and re-read only when its (mtime, size) changes, or while it is
    racy (modified in the last ALLOW_FILE_RACY_SECONDS), at most once per check. A file that is missing, unreadable or invalid never changes the lists in force (the config's
    at startup, the last good ones later); one log line says so, with no contents. A valid file with empty lists is
    valid: nobody matches."""

    def __init__(self, config: dict):
        self.lists = self._lower(config.get("allowed_emails") or [], config.get("allowed_domains") or [])
        self.path = config.get("allow_file") or None
        self.seen = False  # (mtime_ns, size) last handled, None = missing; False = nothing handled yet / read again
        self.warned = False  # same shape: the state we already logged about
        self.checked = float("-inf")  # monotonic time of the last stat
        if self.path:
            self._refresh()

    @staticmethod
    def _lower(emails, domains):
        return {e.lower() for e in emails}, {d.lower() for d in domains}

    @staticmethod
    def _parse(data):
        """The two lists of a valid file, else None. Strict on purpose: a string where a list belongs would iterate
        into characters, and an empty entry would match addresses such as "x@"."""
        if not isinstance(data, dict):
            return None
        lists = []
        for key in ("allowed_emails", "allowed_domains"):
            v = data.get(key)
            if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
                return None
            lists.append(v)
        return AllowList._lower(*lists)

    def _refresh(self):
        now = time.monotonic()
        if now - self.checked < ALLOW_FILE_CHECK_SECONDS:
            return
        self.checked = now
        try:
            st = os.stat(self.path)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            st = sig = None
        if sig == self.seen:
            return
        new = None
        if st is not None and st.st_size <= ALLOW_FILE_MAX_BYTES:
            try:
                with open(self.path, "rb") as f:
                    new = self._parse(json.load(f))
            except (OSError, ValueError, RecursionError):
                pass
        if new is not None:
            self.lists, self.warned = new, False
        elif sig != self.warned:
            self.warned = sig
            log.warning("allow_file missing, unreadable or invalid: keeping the current lists")
        racy = st is not None and abs(time.time() - st.st_mtime) < ALLOW_FILE_RACY_SECONDS
        self.seen = False if racy else sig

    def __call__(self, email: str) -> bool:
        if self.path:
            self._refresh()
        if not email.isascii():  # before lower(): U+212A (Kelvin sign) lower-cases to ASCII "k"
            return False
        emails, domains = self.lists
        email = email.lower()
        return "@" in email and (email in emails or email.rpartition("@")[2] in domains)


make_allow = AllowList


# ---------------------------------------------------------------- adapters

class DevAdapter:
    sign_in = False
    kind = "dev"
    sign_out_url = None

    def __init__(self, env):
        if env.get("FACTORY_ALLOW_DEV_AUTH") != "1":
            raise RuntimeError("dev auth is disabled: set FACTORY_ALLOW_DEV_AUTH=1")

    async def gate_route(self, request):
        return None

    async def authenticate(self, request):
        email = request.headers.get("X-Factory-Dev-User", "").strip()
        return Identity(email) if "@" in email else Refusal(401, "no_credential")  # allow() lower-cases

    async def still_valid(self, who):
        return True


class CloudflareAdapter:
    sign_in = False
    kind = "cloudflare"
    sign_out_url = "/cdn-cgi/access/logout"

    def __init__(self, c):
        self.team = c["team_domain"].rstrip("/")
        self.aud = c["aud"]
        self.jwks = jwt.PyJWKClient(c.get("certs_url") or f"{self.team}/cdn-cgi/access/certs", timeout=5)
        # Blocking key downloads run on their own two threads, never the loop's default pool, and happen at most
        # once per JWKS_MIN_INTERVAL: tokens with random kids from a stranger cannot cause a download flood.
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="jwks")
        self.keys: dict[str, Any] = {}
        self.fetched_at: float | None = None  # monotonic time of the last good download
        self.tried_at: float | None = None  # monotonic time of the last attempt, good or not
        self.lock = asyncio.Lock()

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)

    async def gate_route(self, request):
        return None

    def _fresh(self, kid):
        return kid in self.keys and time.monotonic() - self.fetched_at < JWKS_TTL

    async def _key(self, token):
        kid = jwt.get_unverified_header(token).get("kid")
        if not isinstance(kid, str) or not kid:
            raise jwt.InvalidTokenError("no kid")
        if self._fresh(kid):
            return self.keys[kid]
        async with self.lock:  # concurrent callers wait here and then find the key fetched by the first
            if self._fresh(kid):
                return self.keys[kid]
            now, err = time.monotonic(), None
            if self.tried_at is None or now - self.tried_at >= JWKS_MIN_INTERVAL:
                self.tried_at = now
                try:
                    jwk_set = await asyncio.get_running_loop().run_in_executor(self.pool, self.jwks.get_jwk_set, True)
                    self.keys = {k.key_id: k.key for k in jwk_set.keys if k.key_id}
                    self.fetched_at = now
                except jwt.PyJWKClientConnectionError as e:
                    err = e
            if kid in self.keys:  # fresh, or stale while the endpoint is down / the refresh is rate-limited
                return self.keys[kid]
            if err:
                raise err
            raise jwt.InvalidTokenError("unknown kid")

    async def authenticate(self, request):
        token = request.headers.get("Cf-Access-Jwt-Assertion")
        if not token:
            return Refusal(401, "no_credential")
        try:
            key = await self._key(token)
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.aud, issuer=self.team,
                                leeway=5,  # ponytail: 5 s clock-skew allowance on exp/nbf
                                options={"require": ["exp", "iss", "aud", "nbf"]})
        except jwt.ExpiredSignatureError:
            return Refusal(401, "expired")
        except jwt.InvalidAudienceError:
            return Refusal(401, "bad_audience")
        except jwt.PyJWKClientConnectionError:
            return Refusal(401, "keys_unavailable")
        except jwt.PyJWTError:
            return Refusal(401, "bad_token")  # bad signature, issuer, nbf, unknown kid, garbage
        email = claims.get("email")
        if claims.get("type") != "app" or not isinstance(email, str) or not email:
            return Refusal(401, "bad_claims")
        return Identity(email, float(claims["exp"]))  # allow() lower-cases, after its ASCII check

    async def still_valid(self, who):
        return True  # the relay itself closes at expires_at


class _FakeRequest:
    """authenticate_request only needs .headers; give it just the Authorization header, never the cookies."""

    def __init__(self, authorization):
        self.headers = {"Authorization": authorization}


def _esc(v):
    return html.escape(str(v), quote=False)


def _js(v):
    return json.dumps(v).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _is_page(request):
    """A browser page navigation: GET, wants HTML, not a websocket upgrade."""
    return (request.method == "GET" and "text/html" in request.headers.get("Accept", "")
            and request.headers.get("Upgrade", "").lower() != "websocket")


PAGE_CSS = (":root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--fg:#1b1b1f;--mut:#555a63;--line:#dfe1e6;--acc:#0b57d0}"
            "@media(prefers-color-scheme:dark){:root{--bg:#121316;--card:#1c1d22;--fg:#ececf1;--mut:#a9adb8;--line:#33353d;--acc:#8ab4ff}}"
            "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;background:var(--bg);color:var(--fg);"
            "font:1rem/1.55 system-ui,-apple-system,'Segoe UI',sans-serif}"
            "main{width:100%;max-width:30rem;background:var(--card);border:1px solid var(--line);border-radius:1rem;padding:2rem}"
            "h1{font-size:1.4rem;line-height:1.25;margin:0 0 .75rem}p{margin:.75rem 0}a{color:var(--acc)}.mut{color:var(--mut);font-size:.9rem}"
            ":focus-visible{outline:3px solid var(--acc);outline-offset:2px}#msg{margin:1rem 0}#app{display:grid;justify-items:center}"
            "main:has(#app){max-width:25rem;background:none;border:0;text-align:center;padding:1rem 0}"  # the sign-in form is a card of its own
            "@media(max-width:26rem){main{padding:1.25rem .75rem}}")


def _page(status, heading, body="", *, script=None, clerk_host=None):
    """The one HTML template for every gate page. `body` is HTML the caller has already escaped."""
    nonce = secrets.token_urlsafe(16)
    if clerk_host:  # ClerkJS pages: the Clerk frontend host serves the script and the API; the inline script has a nonce
        csp = (f"default-src 'none'; script-src 'nonce-{nonce}' https://{clerk_host} https://cdn.protect.clerk.com https://challenges.cloudflare.com; "
               f"connect-src 'self' https://{clerk_host} https://*.protect.clerk.com; "
               "style-src 'unsafe-inline'; img-src https://img.clerk.com data:; frame-src https://challenges.cloudflare.com; "
               "worker-src blob:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    else:
        csp = "default-src 'none'; style-src 'unsafe-inline'" + (f"; script-src 'nonce-{nonce}'; connect-src 'self'" if script else "")
    doc = ('<!doctype html><html lang="en"><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width,initial-scale=1">'
           + f"<title>{_esc(heading)}</title><style>{PAGE_CSS}</style><main><h1>{_esc(heading)}</h1>{body}</main>"
           + (f'<script nonce="{nonce}">{script}</script>' if script else ""))
    return web.Response(status=status, text=doc, content_type="text/html", headers={
        "Cache-Control": "no-store", "Content-Security-Policy": csp, "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"})


CLERK_LOAD_JS = """
// Clerk Core 3: the prebuilt UI is its own bundle (@clerk/ui), loaded first and handed to Clerk.load().
function script(src, pk) {
  return new Promise((ok, fail) => {
    const s = document.createElement('script');
    s.async = true; s.crossOrigin = 'anonymous'; s.src = 'https://' + HOST + src;
    if (pk) s.setAttribute('data-clerk-publishable-key', pk);
    s.onload = ok; s.onerror = fail;
    document.head.append(s);
  });
}
function loadClerk(onload, onerror) {
  script('/npm/@clerk/ui@1/dist/ui.browser.js').then(() => script('/npm/@clerk/clerk-js@6/dist/clerk.browser.js', PK))
    .then(onload, onerror);
}
// After sign-in/up Clerk must come back here (not to the Clerk app's own default URL), so this page can finish.
const BACK = location.origin + '/__gate/sign-in';
const CLERK_OPTIONS = () => ({ui: {ClerkUI: window.__internal_ClerkUICtor},
  signInForceRedirectUrl: BACK, signUpForceRedirectUrl: BACK});
"""

SIGN_IN_JS = """const PK = __PK__, HOST = __HOST__, CONTACT = __CONTACT__, CLIENT = __CLIENT__;
const app = document.getElementById('app'), msg = document.getElementById('msg');
function signedInEmail() {
  try { const e = Clerk.user.primaryEmailAddress.emailAddress; return typeof e === 'string' && e ? e : null; }
  catch (e) { return null; }
}
function refuse(status) {
  try { Clerk.unmountSignIn(app); } catch (e) {}
  let text;
  const who = signedInEmail();
  if (status === 403 && who) text = "You're signed in as " + who + ", but this account doesn't have access to " + CLIENT + ". Ask " + CONTACT + " to add you.";
  else if (status === 403) text = "This account doesn't have access. Ask " + CONTACT + " to add you.";
  else if (status === 503) text = 'Sign-in is temporarily unavailable. Please try again in a minute.';
  else text = "We couldn't confirm your sign-in. Please try signing in again.";
  msg.textContent = text + ' ';
  const a = document.createElement('a');
  a.href = '/__gate/sign-out'; a.textContent = 'Sign out and use another account';
  msg.append(a);
}
async function done() {
  try {
    const t = await Clerk.session.getToken();
    const r = await fetch('/__gate/session', {method: 'POST', headers: {Authorization: 'Bearer ' + t}});
    if (r.ok) location.replace('/'); else refuse(r.status);
  } catch (e) { refuse(0); }
}
loadClerk(async () => {
  await Clerk.load(CLERK_OPTIONS());
  if (Clerk.session) return done();
  Clerk.addListener(({session}) => { if (session) done(); });
  Clerk.mountSignIn(app, {forceRedirectUrl: BACK, signUpForceRedirectUrl: BACK});
}, () => { msg.textContent = 'Sign-in could not be loaded. Please reload the page.'; });
""" + CLERK_LOAD_JS

SIGN_OUT_JS = """const PK = __PK__, HOST = __HOST__;
const msg = document.getElementById('msg'), again = document.getElementById('again'), h1 = document.querySelector('h1');
function finish() {
  const t = "You're signed out";
  h1.textContent = t; document.title = t;
  msg.textContent = t + '.'; again.hidden = false;
}
loadClerk(async () => {
  try { await Clerk.load(CLERK_OPTIONS()); await Clerk.signOut(); } catch (e) {}
  finish();
}, finish);
""" + CLERK_LOAD_JS


# Looks every 2 s whether the app answers, and only then leaves the page: nothing reloads or moves the focus while people read it.
READY_JS = """(async () => {
  for (let i = 0; i < 300; i++) {
    await new Promise(ok => setTimeout(ok, 2000));
    try { const r = await fetch(__PATH__, {cache: 'no-store'}); if (r.ok) return location.replace(__NEXT__); } catch (e) {}
  }
})();"""


class ClerkAdapter:
    sign_in = True
    kind = "clerk"
    sign_out_url = "/__gate/sign-out"

    def __init__(self, c, hostname, env, allow, client_name, contact):
        from clerk_backend_api import Clerk
        m = re.fullmatch(r"pk_(?:test|live)_([A-Za-z0-9+/_=-]+)", c["publishable_key"])
        host = base64.b64decode(m[1] + "=" * (-len(m[1]) % 4)).decode("ascii", "replace").rstrip("$") if m else ""
        if not re.fullmatch(r"[a-z0-9.-]+", host):
            raise RuntimeError("bad Clerk publishable_key")
        self.pk, self.frontend_host = c["publishable_key"], host
        if not env.get(c["secret_key_env"]):
            raise RuntimeError(f"env var {c['secret_key_env']} is not set")
        self.secret = env[c["secret_key_env"]]
        # A PEM kept on one line in .env has literal "\n" for its line breaks.
        self.jwt_key = env.get(c["jwt_key_env"]).replace("\\n", "\n") if c.get("jwt_key_env") and env.get(c["jwt_key_env"]) else None
        self.origin = f"https://{hostname}"
        self.allow = allow
        self.client_name, self.contact = client_name, contact
        self.api = Clerk(bearer_auth=self.secret, server_url=c.get("api_url"))  # api_url: tests only
        self.sessions: dict[str, dict] = {}  # gate session id -> {email, sid, uid, expires_at, checked_at}

    def _js(self, template):
        return template.replace("__PK__", _js(self.pk)).replace("__HOST__", _js(self.frontend_host)).replace(
            "__CONTACT__", _js(self.contact)).replace("__CLIENT__", _js(self.client_name))

    async def gate_route(self, request):
        if request.path == "/__gate/sign-in" and request.method == "GET":
            return _page(200, self.client_name,
                         f'<p>Sign in to continue to {_esc(self.client_name)}</p><div id="msg" role="alert"></div>'
                         '<div id="app"></div>', script=self._js(SIGN_IN_JS), clerk_host=self.frontend_host)
        if request.path == "/__gate/sign-out" and _is_page(request):  # a visit, not a picture in a reply that points here
            gate_id = request.cookies.get("factory_gate")
            if gate_id:
                self.sessions.pop(gate_id, None)  # server side first; works with no session at all
            resp = _page(200, "Signing out…",
                         '<p id="msg" role="status">Signing you out...</p><p id="again" hidden><a href="/__gate/sign-in">Sign in again</a></p>',
                         script=self._js(SIGN_OUT_JS), clerk_host=self.frontend_host)
            resp.del_cookie("factory_gate", path="/", secure=True, httponly=True, samesite="Lax")
            for name in request.cookies:
                if CHAT_COOKIE.match(name):
                    resp.del_cookie(name, path="/")
            return resp
        if request.path == "/__gate/session" and request.method == "POST":
            return await self._login(request)
        return None

    async def _login(self, request):
        from clerk_backend_api.security import authenticate_request_async
        from clerk_backend_api.security.types import AuthenticateRequestOptions
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return _refuse(request, 401, "no_credential")
        state = await authenticate_request_async(_FakeRequest(auth), AuthenticateRequestOptions(
            secret_key=self.secret, jwt_key=self.jwt_key, authorized_parties=[self.origin],
            accepts_token=["session_token"]))
        if not state.is_signed_in:
            code = state.reason.value[0] if state.reason and isinstance(state.reason.value, tuple) else "bad_token"
            return _refuse(request, 401, str(code))
        sid, uid = state.payload.get("sid"), state.payload.get("sub")
        if not sid or not uid:
            return _refuse(request, 401, "bad_claims")
        try:
            if not await self._is_active(sid, uid):
                return _refuse(request, 401, "session_inactive")
            user = await self.api.users.get_async(user_id=uid)
        except Exception as e:  # ponytail: any SDK/network/parsing failure fails closed; only the class is logged
            log.warning("clerk api error %s", type(e).__name__)
            return _refuse(request, 503, "clerk_unavailable")
        primary = next((a.email_address for a in user.email_addresses if a.id == user.primary_email_address_id), None)
        if not primary:
            return _refuse(request, 403, "no_email")
        if not self.allow(primary):  # raw: allow() rejects non-ASCII before lower-casing
            return _refuse(request, 403, "not_allowed")
        email = primary.lower()
        now = time.time()
        self.sessions = {k: v for k, v in self.sessions.items() if v["expires_at"] > now}  # prune
        gate_id = secrets.token_urlsafe(32)
        self.sessions[gate_id] = {"email": email, "sid": sid, "uid": uid, "expires_at": now + CLERK_SESSION_TTL,
                                  "checked_at": now}
        resp = web.json_response({"ok": True})
        resp.set_cookie("factory_gate", gate_id, httponly=True, secure=True, samesite="Lax", path="/",
                        max_age=CLERK_SESSION_TTL)
        return resp

    async def _is_active(self, sid, uid):
        s = await self.api.sessions.get_async(session_id=sid)
        return getattr(s.status, "value", s.status) == "active" and s.user_id == uid

    async def _check(self, gate_id, force=False):
        """The live gate session dict, or None (and the session is dropped)."""
        s = self.sessions.get(gate_id)
        if not s or s["expires_at"] <= time.time():
            self.sessions.pop(gate_id, None)
            return None
        if not force and time.time() - s["checked_at"] < CLERK_RECHECK_SECONDS:
            return s
        try:
            ok = await self._is_active(s["sid"], s["uid"])
        except Exception as e:  # ponytail: fail closed and drop the session; the sign-in page re-creates it
            log.warning("clerk api error %s", type(e).__name__)
            ok = False
        if ok and self.sessions.get(gate_id) is s:  # not signed out while we were asking Clerk
            s["checked_at"] = time.time()
            return s
        self.sessions.pop(gate_id, None)
        return None

    async def authenticate(self, request):
        gate_id = request.cookies.get("factory_gate")
        if not gate_id:
            return Refusal(401, "no_credential")
        if gate_id not in self.sessions:
            return Refusal(401, "unknown_session")
        s = await self._check(gate_id)
        if s is None:
            return Refusal(401, "session_inactive")
        return Identity(s["email"], s["expires_at"], ref=gate_id)

    async def still_valid(self, who):
        return await self._check(who.ref, force=True) is not None


# ---------------------------------------------------------------- the gate

def _refuse(request, status, reason, page=None):
    """Log one line (never the email or query) and refuse: an HTML page for a browser navigation, else the reason word."""
    log.warning("refused %s %s %s %s", request.method, request.rel_url.raw_path, status, reason)
    if page is not None and _is_page(request):
        return _page(status, **page)
    return web.Response(status=status, text=reason)


def _hostport(host, port):
    """(allow-list key, host to connect to, port) for a host and port, or None if malformed. IP literals are
    normalised with ipaddress, so [::1], ::1 and [0:0:0:0:0:0:0:1] are one entry; IPv6 keys keep their brackets."""
    host = str(host).strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    port = str(port)
    if not (port.isascii() and port.isdigit() and 0 < int(port) < 65536) or not host or "%" in host:
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        host = str(ip)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9._-]+", host):
            return None
    return (f"[{host}]" if ":" in host else host) + f":{int(port)}", host, int(port)


CHAT_COOKIE = re.compile(r"u[0-9a-f]{12}\.")


def cookie_prefix(email, start):
    """LibreChat's cookies get a prefix in the browser, per person and per start of the company (`start`: a secret made at each start). So on a
    shared computer one person's session never becomes the next one's, and after a restart, when LibreChat no longer knows its old cookies,
    the next click signs people in again instead of showing a login page."""
    return "u" + hmac.new(start.encode(), email.lower().encode(), hashlib.sha256).hexdigest()[:12] + "."


def _cookie_mac(prefix, name, value, start):
    return hmac.new(start.encode(), f"{prefix}{name}={value}".encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:32]


def _chat_set_cookie(line, prefix, start):
    """The value is signed for this person too: copied under another person's prefix (developer tools, a shared computer) it is worth nothing."""
    pair, semi, attributes = line.partition(";")
    name, _, value = (x.strip() for x in pair.partition("="))
    if name in CHAT_SHARED_COOKIES:
        return line
    return f"{prefix}{name}={_cookie_mac(prefix, name, value, start)}.{value}{semi}{attributes}"


def chat_cookies(request, prefix, start):
    """{LibreChat's own cookie name: value} for the cookies that are really this person's."""
    out = {}
    for line in request.headers.getall("Cookie", []):
        for part in line.split(";"):
            name, _, value = part.strip().partition("=")
            mac, dot, value = value.partition(".")
            if name.startswith(prefix) and dot and hmac.compare_digest(
                    mac.encode("utf-8", "surrogateescape"), _cookie_mac(prefix, name[len(prefix):], value, start).encode()):
                out[name[len(prefix):]] = value
    return out


def own_chat_token(request, email):
    """True if the request's Authorization is LibreChat's token for this very person. LibreChat checks the signature; the gate only compares the
    name in it, so that a colleague's token (a shared computer, a tab left open) is worth nothing in another person's login."""
    sent = request.headers.getall("Authorization", [])
    try:
        named = jwt.decode(sent[0][7:], options={"verify_signature": False}).get("email") if len(sent) == 1 and sent[0].startswith("Bearer ") else None
    except jwt.PyJWTError:
        return False
    return isinstance(named, str) and named.lower() == email.lower()


def person_address(email):
    """A made-up address per person, so that LibreChat's limits per address count people, not the whole company behind the gate."""
    return "10." + ".".join(str(b) for b in hashlib.sha256(email.lower().encode()).digest()[:3])


def _forward_headers(request, hostname, token, chat=None):
    """token: Hermes's, replaces the browser's. chat (LibreChat): no token; (this person's cookies, made-up address) instead, and the
    browser's Authorization (LibreChat's own short-lived token) goes through."""
    drop = DROP_REQUEST | HOP_BY_HOP
    if chat:
        drop = drop - {"authorization"} | {"forwarded"} | {h.lower() for h in request.headers if h.lower().startswith("x-forwarded-")}
    for v in request.headers.getall("Connection", []):
        drop |= {t.strip().lower() for t in v.split(",")}
    out = CIMultiDict((k, v) for k, v in request.headers.items() if k.lower() not in drop)
    cookies = [f"{k}={v}" for k, v in chat[0].items()] if chat else []
    for line in [] if chat else request.headers.getall("Cookie", []):
        for part in line.split(";"):
            name = part.split("=", 1)[0].strip()
            low = name.lower()
            if name and low not in DROP_COOKIE_NAMES and not low.startswith(DROP_COOKIE_PREFIXES):
                cookies.append(part.strip())
    if cookies:
        out["Cookie"] = "; ".join(cookies)
    out["Host"] = hostname
    if chat:
        out["X-Forwarded-For"] = chat[1]
        out["X-Forwarded-Proto"] = "https"  # LibreChat only sets its Secure cookies on a request it believes came over https
    else:
        out["Authorization"] = f"Bearer {token}"
    if "Accept-Encoding" not in out:
        out["Accept-Encoding"] = "identity"  # the session does not decompress, so don't let aiohttp ask for gzip
    return out


class Stalled(Exception):
    """A model call that sent nothing in time."""


class Gate:
    def __init__(self, config: dict, env):
        self.cfg = config
        self.hostname = config["hostname"].lower()
        self.upstream = config["upstream"].rstrip("/")
        self.chat = config.get("app") == "librechat"
        self.token = env.get("GATE_HERMES_TOKEN")
        self.egress_allow = set()
        for e in config.get("egress_allow") or []:
            hp = _hostport(*str(e).rpartition(":")[::2])
            if hp:
                self.egress_allow.add(hp[0])
            else:
                log.warning("egress skipped an invalid allow-list entry")
        self.egress_active = 0  # tunnels/requests past the head and the allow-list check
        self.egress_pre = 0  # connections still waiting for their head
        name, contact = config.get("client_name"), config.get("contact")
        self.client_name = name if isinstance(name, str) and name.strip() else "your assistant"
        self.contact = contact if isinstance(contact, str) and contact.strip() else "the person who gave you this link"
        self.egress_port = config.get("egress_port", 3128)
        self.lockdown = config.get("lockdown") is True
        self.model_held = 0
        self.model = config.get("model")  # {upstream, key_env, header, port}: the relay is off without it
        if self.model:
            m = self.model
            for name in ("GATE_MODEL_TOKEN", m["key_env"]):
                if not env.get(name):
                    raise RuntimeError(f"env var {name} is not set")
            if m["header"] not in ("authorization", "x-api-key"):
                raise RuntimeError("model.header must be 'authorization' or 'x-api-key'")
            self.model_token, self.model_key = env["GATE_MODEL_TOKEN"].encode(), env[m["key_env"]]
            self.model_upstream, self.model_port = m["upstream"].rstrip("/"), m["port"]
        allow = self.allow = make_allow(config)
        provider = config["provider"]
        if provider == "dev":
            self.adapter = DevAdapter(env)
        elif provider == "cloudflare-access":
            self.adapter = CloudflareAdapter(config["cloudflare"])
        elif provider == "clerk":
            self.adapter = ClerkAdapter(config["clerk"], self.hostname, env, allow, self.client_name, self.contact)
        else:
            raise RuntimeError(f"unknown auth provider {provider!r}")
        self.oidc = None
        self.renewals = {}  # (cookie prefix, session token) -> (until, task)
        if self.chat:
            self.oidc = oidc.Provider(self.hostname, config["oidc"]["host"], config["oidc"]["port"], env["GATE_OIDC_PEM"], env["GATE_OIDC_SECRET"],
                                      self.adapter.sign_out_url)
        self.session: aiohttp.ClientSession | None = None

    async def lifecycle(self, app):
        # One upstream session; DummyCookieJar so Hermes's Set-Cookie is never replayed to another user;
        # auto_decompress=False so bodies pass through untouched.
        # ponytail: limit=0 (no ceiling): the default 100-connection cap queues the 101st concurrent stream/websocket. A gate serves one company's staff
        # (each websocket costs ~135 KB, measured), so the real bounds are the authenticated users and the process's fd limit.
        self.session = aiohttp.ClientSession(auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar(),
                                             connector=aiohttp.TCPConnector(limit=0),
                                             timeout=aiohttp.ClientTimeout(total=None, sock_connect=10))
        server = await asyncio.start_server(self._egress, self.cfg.get("listen_host", "0.0.0.0"), self.egress_port)
        self.egress_port = server.sockets[0].getsockname()[1]
        runner = None
        oidc_runner = await self.oidc.serve(self.cfg.get("listen_host", "0.0.0.0")) if self.oidc else None
        if oidc_runner:
            self.oidc_port = oidc_runner.addresses[0][1]
        if self.model:  # a second app on its own port, so the relay can never be a path on :8080
            app = web.Application(client_max_size=MODEL_MAX_BODY)
            app.router.add_route("*", "/{tail:.*}", self._model)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            await web.TCPSite(runner, self.cfg.get("listen_host", "0.0.0.0"), self.model_port).start()
            self.model_port = runner.addresses[0][1]
        yield
        server.close()  # ponytail: no wait_closed(); open tunnels die with the process
        for r in (runner, oidc_runner):
            if r:
                await r.cleanup()
        await self.session.close()
        if hasattr(self.adapter, "close"):
            self.adapter.close()

    # ---- refusal pages (all text is escaped; the email goes into the page only, never into a log line)
    @staticmethod
    def _same_url(request):
        return html.escape("/" + request.rel_url.raw_path_qs.lstrip("/"))  # same URL; no "//host" tricks

    def _page_unauth(self, request):
        if self.adapter.kind == "cloudflare":
            href = self._same_url(request)
            return {"heading": "Please sign in again", "body": "<p>Your sign-in has expired or is missing. Reload the page "
                    f'to sign in again.</p><p><a href="{href}">Reload</a></p>'}
        return {"heading": "Not signed in."}

    def _page_denied(self, email):
        body = (f"<p>You're signed in as <strong>{_esc(email)}</strong>, but this account doesn't have access to "
                f"{_esc(self.client_name)}. Ask {_esc(self.contact)} to add you.</p>")
        if self.adapter.sign_out_url:
            body += f'<p><a href="{self.adapter.sign_out_url}">Sign out</a></p>'
        return {"heading": "No access", "body": body}

    def _page_starting(self, request):
        signing_in = request.path.startswith("/oauth/")  # LibreChat's sign-in step: begin again at the start page
        href = "/" if signing_in else self._same_url(request)
        go = "/" if signing_in else "/" + request.rel_url.raw_path_qs.lstrip("/")
        return {"heading": f"{self.client_name} is starting",  # no timed refresh: it disorients screen-reader users (WCAG 2.2.1, 3.2.5)
                "body": "<p>This page opens the assistant by itself as soon as it is ready, usually within a minute.</p>"
                        f'<p class="mut">Still here after 2 minutes? Tell {_esc(self.contact)}. <a href="{href}">Reload</a></p>',
                "script": READY_JS.replace("__PATH__", _js("/readyz" if self.chat else "/api/status")).replace("__NEXT__", _js(go))}

    # ---- request path (SPEC "Gate" steps 1-6)
    async def handle(self, request):
        if request.method == "GET" and request.path == "/__gate/health":
            return web.Response(text="ok")
        if request.host.lower() != self.hostname:
            return _refuse(request, 403, "bad_host", {"heading": "This address isn't set up."})  # names nothing
        origin = request.headers.get("Origin")
        if origin is not None and origin != f"https://{self.hostname}":
            return _refuse(request, 403, "bad_origin", {"heading": "Request blocked", "body":
                           "<p>This request came from another site and was blocked.</p>"})
        routed = await self.adapter.gate_route(request)
        if routed is not None:
            return routed
        who = await self.adapter.authenticate(request)
        if isinstance(who, Refusal):
            if self.adapter.sign_in and _is_page(request):
                log.warning("refused %s %s 302 %s", request.method, request.rel_url.raw_path, who.reason)
                return web.HTTPFound("/__gate/sign-in")
            return _refuse(request, who.status, who.reason, self._page_unauth(request))
        if not self.allow(who.email):
            return _refuse(request, 403, "not_allowed", self._page_denied(who.email))
        if self.chat:  # has its own list of refused paths
            return await self._chat(request, who.email)
        if self.lockdown and locked_path(request.rel_url.raw_path, request.method):  # HTTP and websocket upgrades alike (/api/pty)
            return _refuse(request, 403, "locked_by_admin")
        headers = _forward_headers(request, self.hostname, self.token)
        # The browser's own ?token= is dropped (ponytail: Hermes REST uses Authorization, so nothing legit needs it).
        query = [(k, v) for k, v in request.rel_url.query.items() if k != "token"]
        url = URL(self.upstream + request.rel_url.raw_path, encoded=True)
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return await self._relay_ws(request, who, url.with_query(query + [("token", self.token)]), headers)
        return await self._proxy(request, url.with_query(query), headers)

    async def _chat(self, request, email):
        """LibreChat behind the gate: the same proxy, plus a silent sign-in to the person's own account."""
        if request.path == oidc.AUTHORIZE and request.method == "GET":
            return self.oidc.authorize(request, email)
        if chat_locked_path(request.rel_url.raw_path, request.method) or request.headers.get("Upgrade"):  # LibreChat's chat needs no websocket
            return _refuse(request, 403, "locked_by_admin")
        if ".." in unquote(unquote(request.rel_url.raw_path)).replace("\\", "/").split("/"):  # no page of LibreChat's needs it
            return _refuse(request, 403, "bad_path")
        prefix = cookie_prefix(email, self.oidc.secret)
        cookies = chat_cookies(request, prefix, self.oidc.secret)
        if (_is_page(request) and not request.path.startswith("/oauth/") and "refreshToken" not in cookies
                and not {"error", "redirect"} & set(request.query)):  # those two: LibreChat's own "login failed" page, or this would loop
            resp = web.Response(status=302, headers={"Location": "/oauth/openid", "Cache-Control": "no-store"})
            for name in request.cookies:  # left by another person or an earlier start
                if CHAT_COOKIE.match(name) and not name.startswith(prefix):
                    resp.del_cookie(name, path="/")
            return resp
        url = URL(self.upstream + request.rel_url.raw_path_qs, encoded=True)
        headers = _forward_headers(request, self.hostname, None, (cookies, person_address(email)))
        if not own_chat_token(request, email):  # dropped, not refused: LibreChat then gives the page this person's own token
            headers.popall("Authorization", None)
        if request.method == "POST" and request.path == "/api/auth/refresh" and "refreshToken" in cookies:
            return await self._renew(request, url, headers, prefix, cookies["refreshToken"])
        return await self._proxy(request, url, headers, prefix=prefix)

    async def _renew(self, request, url, headers, prefix, token):
        """LibreChat's session token works once, and its page does not coordinate tabs: several that renew together (a browser that opens its tabs
        again) would end on a login page. So LibreChat is asked once, and every tab that sent the same token gets that answer. The key holds the
        person's own prefix, and the token came out of a cookie signed for that person: nobody gets a colleague's answer."""
        body, now = await request.read(), time.monotonic()

        async def ask():
            async with asyncio.timeout(30), self.session.post(url, headers=headers, data=body, allow_redirects=False) as up:
                return up.status, list(up.headers.items()), await up.read()

        self.renewals = {k: v for k, v in self.renewals.items() if v[0] > now}
        key = (prefix, token)
        if key not in self.renewals:
            self.renewals[key] = now + RENEW_SECONDS, asyncio.create_task(ask())
        kept = self.renewals[key]
        try:
            status, got, answer = await asyncio.shield(kept[1])  # a tab that closes does not take the answer from the others
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as e:
            log.warning("upstream error %s %s %s", request.method, request.rel_url.raw_path, type(e).__name__)
            status, got, answer = 502, [], b"upstream_error"
        if status >= 500 and self.renewals.get(key) is kept:  # still starting: the next try asks again
            del self.renewals[key]
        resp = web.Response(status=status, body=answer)
        for k, v in got:
            if k.lower() not in HOP_BY_HOP | {"content-length"}:
                resp.headers.add(k, _chat_set_cookie(v, prefix, self.oidc.secret) if k.lower() == "set-cookie" else v)
        return resp

    async def _proxy(self, request, url, headers, relay=False, prefix=None, body=None, first=None):
        """body: bytes already read (a model call that may be made twice). first: seconds until something must have arrived, else Stalled."""
        resp = None
        page = not relay and _is_page(request)  # the starting page is for browser navigations to Hermes, not model calls
        try:
            if body is None and request.can_read_body:
                body = request.content  # streamed, chunked bodies included
            async with asyncio.timeout(first) as limit, self.session.request(request.method, url, headers=headers, data=body,
                                                                             allow_redirects=False) as up:
                start = await up.content.readany() if first else b""
                limit.reschedule(None)
                if up.status in (502, 503) and page:  # Hermes is not up yet
                    log.warning("upstream status %s %s %s", request.method, request.rel_url.raw_path, up.status)
                    return _page(503, **self._page_starting(request))
                resp =web.StreamResponse(status=up.status, reason=up.reason)
                drop = set(HOP_BY_HOP)
                for v in up.headers.getall("Connection", []):
                    drop |= {t.strip().lower() for t in v.split(",")}
                for k, v in up.headers.items():
                    if prefix and k.lower() == "set-cookie":
                        v = _chat_set_cookie(v, prefix, self.oidc.secret)
                    if k.lower() not in drop and not (relay and self.model_key in v):  # a relay upstream must not echo the key back to Hermes
                        resp.headers.add(k, v)
                if prefix and up.content_type == "text/html":
                    resp.headers.add("Content-Security-Policy", CHAT_CSP)
                    resp.headers["Permissions-Policy"] = "microphone=(), camera=(), geolocation=()"
                await resp.prepare(request)
                if start:
                    await resp.write(start)
                async for chunk in up.content.iter_any():  # no buffering: SSE chunks go out as they arrive
                    await resp.write(chunk)
                await resp.write_eof()
                return resp
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as e:
            log.warning("upstream error %s %s %s", request.method, request.rel_url.raw_path, type(e).__name__)
            if resp is None and first and isinstance(e, TimeoutError):
                raise Stalled from None
            if resp is None:
                return _page(503, **self._page_starting(request)) if page else web.Response(status=502, text="upstream_error")
            request.transport and request.transport.close()  # cut a half-sent stream
            return resp
        # ponytail: a long HTTP stream is not cut at identity expiry; only websockets are (per spec)

    # ---- model-key relay (model.port): Hermes's token in, the real key out
    async def _model(self, request):
        def refuse(status, reason):
            path = request.raw_path.partition("?")[0]
            log.warning("refused %s %s %s %s", request.method, path if re.fullmatch(r"[\w./:@-]{1,200}", path) else "<invalid>",
                        status, reason)
            return web.Response(status=status, text=reason)

        if request.method not in ("GET", "POST"):
            return refuse(405, "method_not_allowed")
        auth = request.headers.get("Authorization", "")
        offered = [auth[7:] if auth.startswith("Bearer ") else "", *(request.headers.get(h, "") for h in MODEL_TOKEN_HEADERS),
                   *request.rel_url.query.getall("key", [])]
        if not any(hmac.compare_digest(o.encode("utf-8", "surrogateescape"), self.model_token) for o in offered):
            return refuse(401, "bad_model_token")
        path = request.raw_path.partition("?")[0]  # as received: aiohttp's own parsing may normalise rel_url
        if ".." in path or "//" in path or "%" in path or not MODEL_PATH.fullmatch(path):
            return refuse(403, "model_path_not_allowed")
        drop = MODEL_DROP | HOP_BY_HOP
        for v in request.headers.getall("Connection", []):
            drop |= {t.strip().lower() for t in v.split(",")}
        headers = CIMultiDict((k, v) for k, v in request.headers.items() if k.lower() not in drop and not k.lower().startswith("proxy-"))
        if self.model["header"] == "authorization":
            headers["Authorization"] = f"Bearer {self.model_key}"
        else:
            headers["x-api-key"] = self.model_key
        if "Accept-Encoding" not in headers:
            headers["Accept-Encoding"] = "identity"
        query = [(k, v) for k, v in request.rel_url.query.items() if k != "key"]
        url = URL(self.model_upstream + path, encoded=True).with_query(query)
        size = min(request.content_length or (MODEL_MAX_BODY if request.can_read_body else 0), MODEL_MAX_BODY)
        try:
            if self.model_held + size > MODEL_MAX_HELD:
                size = 0
                return refuse(503, "busy")
            self.model_held += size
            return await self._model_call(request, url, headers, await request.read() or None, refuse)
        except web.HTTPRequestEntityTooLarge:
            return refuse(413, "too_large")
        finally:
            self.model_held -= size

    async def _model_call(self, request, url, headers, body, refuse):
        # Only a streamed call: it begins to answer early. A whole answer may rightly take minutes to write.
        streamed = request.method == "POST" and re.search(rb'"stream"\s*:\s*true', body or b"")
        for first in MODEL_FIRST_SECONDS if streamed else (None,):
            try:
                return await self._proxy(request, url, headers, relay=True, body=body, first=first)
            except Stalled:
                pass
        return refuse(504, "model_stalled")

    async def _relay_ws(self, request, who, url, headers):
        if not web.WebSocketResponse().can_prepare(request).ok:  # POST, no Sec-WebSocket-Key, ...: no upstream socket
            return _refuse(request, 400, "bad_upgrade")
        protocols = [p.strip() for p in request.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
        try:
            up = await self.session.ws_connect(url, headers=headers, protocols=protocols, max_msg_size=MAX_WS_MESSAGE)
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as e:
            log.warning("upstream error %s %s %s", request.method, request.rel_url.raw_path, type(e).__name__)
            return web.Response(status=502, text="upstream_error")
        try:
            ws = web.WebSocketResponse(protocols=[up.protocol] if up.protocol else (), max_msg_size=MAX_WS_MESSAGE)
            await ws.prepare(request)
        except BaseException:
            await up.close()
            raise

        async def pump(src, dst, back=None):
            """back: the browser's socket, set only for browser-to-agent frames under lock-down: calls to refuse are answered here."""
            async for m in src:
                if m.type not in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                    break
                if back is not None and (ids := locked_call(m.data)) is not None:
                    log.warning("refused ws frame %s 403 locked_by_admin", request.rel_url.raw_path)
                    for i in ids:  # id null when the frame had none
                        await back.send_str(json.dumps({"jsonrpc": "2.0", "id": i, "error": LOCKED_ERROR}))
                    continue
                if m.type == aiohttp.WSMsgType.TEXT:
                    await dst.send_str(m.data)
                else:
                    await dst.send_bytes(m.data)

        async def watch():
            while True:
                left = None if who.expires_at is None else who.expires_at - time.time()
                if left is not None and left <= 0:
                    return
                await asyncio.sleep(WS_CHECK_SECONDS if left is None else min(WS_CHECK_SECONDS, left))
                if who.expires_at is not None and time.time() >= who.expires_at:
                    return
                if not await self.adapter.still_valid(who) or not self.allow(who.email):  # also: removed from the live list
                    return

        tasks = [asyncio.create_task(c) for c in (pump(ws, up, ws if self.lockdown else None), pump(up, ws), watch())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            watcher_done = tasks[2].done() and not tasks[2].cancelled()
            await asyncio.gather(ws.close(code=1008 if watcher_done else 1000), up.close(), return_exceptions=True)
        return ws

    # ---- egress proxy (:3128)
    async def _egress(self, reader, writer):
        if self.egress_pre >= EGRESS_PRE_FACTOR * EGRESS_MAX:  # silent sockets cannot hold slots: they are shed here, unanswered
            writer.close()
            return
        self.egress_pre += 1
        up_writer, tasks, slot = None, [], False
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), EGRESS_HEAD_SECONDS)
            finally:
                self.egress_pre -= 1
            lines = head.decode("latin-1").split("\r\n")[:-2]
            method, target, _ = lines[0].split(" ", 2)
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                hp = _hostport(host, port)
            else:
                u = URL(target)
                if u.scheme != "http" or not u.host:
                    return await self._egress_reply(writer, "400 Bad Request")
                hp = _hostport(u.host, u.port or 80)
            if hp is None:
                return await self._egress_reply(writer, "400 Bad Request")
            key, host, port = hp
            if key not in self.egress_allow:
                log.warning("egress refused %s", key if re.fullmatch(r"[\w.:\[\]-]{1,260}", key) else "<invalid>")
                return await self._egress_reply(writer, "403 Forbidden")
            if self.egress_active >= EGRESS_MAX:
                return await self._egress_reply(writer, "503 Service Unavailable")
            self.egress_active += 1
            slot = True
            try:
                ur, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
            except (OSError, asyncio.TimeoutError, ValueError):
                return await self._egress_reply(writer, "502 Bad Gateway")
            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            else:
                # ponytail: one request per connection (Connection: close); no keep-alive, no pipelining
                hdrs = [h for h in lines[1:] if h.split(":", 1)[0].strip().lower()
                        not in ("proxy-connection", "proxy-authorization", "connection", "keep-alive", "host")]
                hdrs.append("Host: " + (f"[{host}]" if ":" in host else host) + ("" if port == 80 else f":{port}"))
                up_writer.write("\r\n".join([f"{method} {u.raw_path_qs} HTTP/1.1", *hdrs, "Connection: close", "", ""])
                                .encode("latin-1"))
            active = [time.monotonic()]  # last byte seen in either direction
            c2u = asyncio.create_task(self._pipe(reader, up_writer, active))
            u2c = asyncio.create_task(self._pipe(ur, writer, active))
            idle = asyncio.create_task(self._idle(active))
            tasks = [c2u, u2c, idle]
            # tunnel: stop when either side closes; plain HTTP: stop when the response is done; both: stop when idle
            await asyncio.wait({c2u, u2c, idle} if method == "CONNECT" else {u2c, idle},
                               return_when=asyncio.FIRST_COMPLETED)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ValueError, OSError):
            pass  # malformed or dropped request; nothing worth logging (and nothing safe to log)
        finally:
            if slot:
                self.egress_active -= 1
            for t in tasks:
                t.cancel()
            for w in (writer, up_writer):
                if w is not None:
                    w.close()

    @staticmethod
    async def _idle(active):
        while (left := EGRESS_IDLE_SECONDS - (time.monotonic() - active[0])) > 0:
            await asyncio.sleep(left)

    @staticmethod
    async def _egress_reply(writer, status):
        writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()

    @staticmethod
    async def _pipe(r, w, active):
        try:
            while data := await r.read(65536):
                active[0] = time.monotonic()
                w.write(data)
                await w.drain()
        except OSError:
            pass


GATE = web.AppKey("gate", Gate)


def build_app(config: dict, env=None) -> web.Application:
    env = os.environ if env is None else env
    for name in ("GATE_OIDC_PEM", "GATE_OIDC_SECRET") if config.get("app") == "librechat" else ("GATE_HERMES_TOKEN",):
        if not env.get(name):
            raise RuntimeError(f"{name} is not set")
    gate = Gate(config, env)
    app = web.Application()
    app[GATE] = gate
    app.cleanup_ctx.append(gate.lifecycle)
    app.router.add_route("*", "/{tail:.*}", gate.handle)
    return app


def quiet_bad_requests(record):
    """aiohttp logs the beginning of a malformed header line, which may be a cookie: keep the line, drop what it quotes."""
    if record.exc_info and isinstance(record.exc_info[1], aiohttp.http_exceptions.HttpProcessingError):
        record.msg, record.args, record.exc_info, record.exc_text = "refused a malformed request", (), None, None
    return True


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger("aiohttp.server").addFilter(quiet_bad_requests)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # the Clerk library's: at INFO it logs session and user ids
    try:
        config = json.loads(os.environ["GATE_CONFIG"])
        app = build_app(config)
    except (KeyError, ValueError, RuntimeError) as e:
        sys.exit(f"gate: cannot start: {type(e).__name__}: {e}")  # messages name keys/vars, never values
    web.run_app(app, host=config.get("listen_host", "0.0.0.0"), port=config.get("listen_port", 8080),
                print=None, access_log=None)


if __name__ == "__main__":
    main()
