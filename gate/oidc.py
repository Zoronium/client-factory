"""The gate as a small OpenID Connect provider for ONE app behind it (LibreChat), so staff who passed the gate are signed in to their own
account there without a second login. Authorization-code flow with PKCE (S256), RS256 ID tokens, codes that work once for 60 seconds.

Two places, on purpose: /__gate/oidc/authorize is on the public side, behind the gate's own sign-in and allow-list; everything else
(discovery, keys, token, userinfo) is on a TLS port only the app's internal Docker network can reach. Keys and secrets live in memory."""
import base64
import hashlib
import hmac
import secrets
import ssl
import tempfile
import time
from urllib.parse import unquote

import jwt
from aiohttp import web
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jwt.algorithms import RSAAlgorithm
from yarl import URL

CLIENT_ID = "librechat"
CALLBACK = "/oauth/openid/callback"  # LibreChat's OPENID_CALLBACK_URL
AUTHORIZE = "/__gate/oidc/authorize"
CODE_SECONDS = 60
CODES_EACH = 20  # open sign-ins per person; the oldest goes first
TOKEN_SECONDS = 300
KID = "gate"


def subject(email):
    return hashlib.sha256(email.lower().encode()).hexdigest()


def display_name(email):
    """sam.smith@x -> Sam Smith: LibreChat greets people by name and no gate login gives one."""
    return " ".join(w.capitalize() for w in email.split("@")[0].replace("_", ".").replace("+", ".").split(".") if w) or email


class Provider:
    def __init__(self, hostname, host, port, pem, client_secret, sign_out_url=None, now=time.time):
        self.origin, self.issuer, self.port, self.now = f"https://{hostname}", f"https://{host}:{port}", port, now
        self.pem, self.secret = pem.encode(), client_secret
        self.key = load_pem_private_key(self.pem, None)
        self.jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True) | {"kid": KID, "use": "sig", "alg": "RS256"}
        self.sign_out_url = self.origin + sign_out_url if sign_out_url else None
        self.codes = {}  # code -> {email, nonce, challenge, until}
        self.tokens = {}  # access token -> {claims, until}

    def _keep(self, store, value, seconds):
        now = self.now()
        for old in [k for k, v in store.items() if v["until"] <= now]:
            del store[old]
        mine = [k for k, v in store.items() if v.get("email") == value.get("email")] if "email" in value else []
        for old in mine[:max(0, len(mine) - CODES_EACH + 1)]:
            del store[old]
        key = secrets.token_urlsafe(32)
        store[key] = value | {"until": now + seconds}
        return key

    def _take(self, store, key):
        got = store.pop(key, None)  # once only, whatever happens next
        return got if got and got["until"] > self.now() else None

    # ---- public side: called by the gate for someone it has just authenticated and allowed
    def authorize(self, request, email):
        q = request.query
        if q.get("client_id") != CLIENT_ID or q.get("redirect_uri") != self.origin + CALLBACK:  # never redirect anywhere else
            return web.Response(status=400, text="bad_client")
        if q.get("response_type") != "code" or not q.get("state") or q.get("code_challenge_method") != "S256" \
                or len(q.get("code_challenge", "")) != 43 or len(q.get("nonce", "")) > 256 or len(q["state"]) > 512:
            return web.Response(status=400, text="bad_request")
        code = self._keep(self.codes, {"email": email.lower(), "nonce": q.get("nonce"), "challenge": q["code_challenge"]}, CODE_SECONDS)
        back = URL(self.origin + CALLBACK).with_query({"code": code, "state": q["state"], "iss": self.issuer})
        return web.Response(status=302, headers={"Location": str(back), "Cache-Control": "no-store"})

    # ---- internal side
    async def discovery(self, request):
        doc = {"issuer": self.issuer, "authorization_endpoint": self.origin + AUTHORIZE, "token_endpoint": self.issuer + "/token",
               "userinfo_endpoint": self.issuer + "/userinfo", "jwks_uri": self.issuer + "/jwks", "response_types_supported": ["code"],
               "grant_types_supported": ["authorization_code"], "subject_types_supported": ["public"], "scopes_supported": ["openid", "email", "profile"],
               "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
               "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
               "authorization_response_iss_parameter_supported": True}
        if self.sign_out_url:
            doc["end_session_endpoint"] = self.sign_out_url
        return web.json_response(doc)

    async def keys(self, request):
        return web.json_response({"keys": [self.jwk]})

    def _client_ok(self, request, form):
        who, secret = form.get("client_id"), form.get("client_secret")
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                who, _, secret = base64.b64decode(auth[6:], validate=True).decode().partition(":")
            except ValueError:
                return False
            who, secret = unquote(who), unquote(secret)
        return who == CLIENT_ID and isinstance(secret, str) and hmac.compare_digest(secret.encode(), self.secret.encode())

    async def token(self, request):
        def refuse(status, error):
            return web.json_response({"error": error}, status=status, headers={"Cache-Control": "no-store"})

        form = await request.post()
        if not self._client_ok(request, form):
            return refuse(401, "invalid_client")
        if form.get("grant_type") != "authorization_code":
            return refuse(400, "unsupported_grant_type")
        got = self._take(self.codes, form.get("code"))
        proof = base64.urlsafe_b64encode(hashlib.sha256(str(form.get("code_verifier", "")).encode()).digest()).rstrip(b"=").decode()
        if not got or form.get("redirect_uri") != self.origin + CALLBACK or not hmac.compare_digest(proof.encode(), got["challenge"].encode()):
            return refuse(400, "invalid_grant")
        person = {"sub": subject(got["email"]), "email": got["email"], "email_verified": True, "name": display_name(got["email"]),
                  "given_name": display_name(got["email"]), "preferred_username": got["email"]}
        now = int(self.now())
        claims = person | {"iss": self.issuer, "aud": CLIENT_ID, "iat": now, "exp": now + TOKEN_SECONDS, **({"nonce": got["nonce"]} if got["nonce"] else {})}
        return web.json_response({"access_token": self._keep(self.tokens, {"claims": person}, TOKEN_SECONDS), "token_type": "Bearer",
                                  "expires_in": TOKEN_SECONDS, "id_token": jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": KID})},
                                 headers={"Cache-Control": "no-store"})

    async def userinfo(self, request):
        got = self.tokens.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if not got or got["until"] <= self.now():
            return web.Response(status=401, text="invalid_token")
        return web.json_response(got["claims"])

    async def serve(self, host):
        """Start the internal TLS listener; returns its runner (port 0 = any free one, for tests)."""
        app = web.Application(client_max_size=64 * 1024)
        app.add_routes([web.get("/.well-known/openid-configuration", self.discovery), web.get("/jwks", self.keys),
                        web.post("/token", self.token), web.get("/userinfo", self.userinfo)])
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.NamedTemporaryFile(suffix=".pem", delete_on_close=False) as file:  # ssl only loads a certificate from a file
            file.write(self.pem)
            file.close()
            tls.load_cert_chain(file.name)
        await web.TCPSite(runner, host, self.port, ssl_context=tls).start()
        return runner


def new_pem(host):
    """A private key and a self-signed certificate for `host`, in one PEM: the TLS identity of the internal port and the ID-token key."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host[:64])])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))  # made again at every start
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            + cert.public_bytes(serialization.Encoding.PEM)).decode()


if __name__ == "__main__":  # the factory runs `python oidc.py <host>` in a throwaway container and keeps the answer in memory
    import sys
    print(new_pem(sys.argv[1]), end="")
