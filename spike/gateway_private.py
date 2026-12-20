# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""Does factory.gateway_config() do what it promises? On throwaway gp-* containers on this PC's Docker; fake keys, no internet model.

  uv run spike/gateway_private.py

Old config first (the checks must be able to fail), then today's config on the SAME volume: chat text not stored, virtual key kept,
a provider error retried, a dead stream ended, config.db copied back after damage. Exit 1 on any failure.
"""
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

os.environ["FACTORY_DOCKER_HOST"] = "local"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import factory  # noqa: E402

IMG, NET, VOL, GW, MOCK = factory.GATEWAY_IMAGE, "gp-net", "gp-data", "gp-bifrost", "gp-mock"
PW, results = "Aa1!" + secrets.token_hex(12), []
MOCK_SRC = r'''
import http.server, json, time, collections
hits = collections.Counter()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, status, body, kind="application/json"):
        self.send_response(status); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self): self.send(200, json.dumps(hits).encode())
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        model = body["model"]; hits[model] += 1; n = hits[model]
        if model == "fail-once" and n == 1 or model == "fail": return self.send(500, b'{"error":{"message":"boom"}}')
        chunk = {"id": "1", "object": "chat.completion.chunk", "created": 1, "model": model, "choices": [{"index": 0, "delta": {"role": "assistant", "content": "mock-reply"}, "finish_reason": None}]}
        if body.get("stream"):
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Connection", "close"); self.end_headers()
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n"); self.wfile.flush()
            if model == "dead-stream": time.sleep(600)
            chunk["choices"][0].update(delta={}, finish_reason="stop")
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\ndata: [DONE]\n\n"); self.close_connection = True; return
        self.send(200, json.dumps({"id": "1", "object": "chat.completion", "created": 1, "model": model, "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "mock-reply"}}]}).encode())
http.server.ThreadingHTTPServer(("0.0.0.0", 3199), H).serve_forever()
'''
# Run in the mock container: {vk value hash or None, [status, has reply, seconds]} for one call. The virtual key is never printed.
CALL = r'''
import base64, hashlib, json, sys, time, urllib.request, urllib.error
pw, text, model, stream = sys.argv[1:5]
def go(m, p, b=None, h=None):
    r = urllib.request.Request("http://gp-bifrost:8080" + p, method=m, headers={"Content-Type": "application/json", **(h or {"Authorization": "Basic " + base64.b64encode(("admin:" + pw).encode()).decode()})}, data=None if b is None else json.dumps(b).encode())
    try:
        x = urllib.request.urlopen(r, timeout=200); return x.status, x.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
    except Exception as e: return 0, type(e).__name__.encode()
vk = next((k for k in json.loads(go("GET", "/api/governance/virtual-keys")[1]).get("virtual_keys") or [] if k["name"] == "gp"), None)
made = not vk
if made:
    vk = json.loads(go("POST", "/api/governance/virtual-keys", {"name": "gp", "is_active": True, "budgets": [{"max_limit": 5.0, "reset_duration": "1M"}], "provider_configs": [{"provider": "openai", "weight": 1.0, "allowed_models": ["ok", "fail", "fail-once", "dead-stream"], "key_ids": ["*"]}]})[1])["virtual_key"]
t = time.time(); s, b = go("POST", "/v1/chat/completions", {"model": "openai/" + model, "stream": stream == "1", "messages": [{"role": "user", "content": text}]}, {"Authorization": "Bearer " + vk["value"]})
print(json.dumps({"vk": hashlib.sha256(vk["value"].encode()).hexdigest()[:8], "made": made, "status": s, "said": "" if s == 200 else b[:160].decode(errors="replace"), "reply": b"mock-reply" in b, "seconds": round(time.time() - t, 1), "hits": json.loads(urllib.request.urlopen("http://127.0.0.1:3199/").read())}))
'''


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}".rstrip(), flush=True)


def d(*a, inp=None, env=None, ok=False):
    return factory.docker(list(a), env_extra=env, input=inp, check=not ok)


def clean():
    d("rm", "-f", GW, MOCK, ok=True), d("volume", "rm", VOL, ok=True), d("network", "rm", NET, ok=True)


def sh(script, inp=None):
    return d("run", "--rm", "-i", "--network", "none", "-v", f"{VOL}:/app/data", "--entrypoint", "sh", IMG, "-c", script, inp=inp).stdout.decode()


def boot(config=None):
    d("rm", "-f", GW, ok=True)
    if config:
        sh("cat > /app/data/config.json", json.dumps(config).encode())
    started = time.monotonic()
    d("run", "-d", "--name", GW, "--network", NET, "-v", f"{VOL}:/app/data", "-e", "GATEWAY_ADMIN_PASSWORD", "-e", "GATEWAY_OPENAI_KEY", IMG,
      env={"GATEWAY_ADMIN_PASSWORD": PW, "GATEWAY_OPENAI_KEY": "sk-fake"})
    while d("exec", GW, "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/health", ok=True).returncode:
        if time.monotonic() - started > 90:
            raise SystemExit("gateway not healthy in 90 s: " + d("logs", "--tail", "8", GW, ok=True).stdout.decode(errors="replace"))
        time.sleep(0.5)
    print(f"      gateway healthy after {time.monotonic() - started:.0f} s")


def call(model="ok", text="hi", stream=False):
    return json.loads(d("exec", "-i", MOCK, "python", "-", PW, text, model, str(int(stream)), inp=CALL.encode()).stdout)


def on_disk(text, wait):
    for _ in range(wait):  # the log is written in the background
        if found := sh(f"grep -l -a -r -- {text} /app/data; true").split():
            return found
        time.sleep(1)
    return []


def main():
    clean()
    try:
        d("network", "create", NET), d("volume", "create", VOL)
        d("run", "-d", "--name", MOCK, "--network", NET, "-e", "SRC", "python:3.12-slim", "python", "-c", "import os;exec(os.environ['SRC'])", env={"SRC": MOCK_SRC})
        new = factory.gateway_config({"openai": "x"}, f"http://{MOCK}:3199")
        new["providers"]["openai"]["network_config"]["allow_private_network"] = True  # the mock only
        old = json.loads(json.dumps(new))
        old["client"] = {"enforce_auth_on_inference": True}
        old["providers"]["openai"]["network_config"] = {"base_url": f"http://{MOCK}:3199", "allow_private_network": True}
        boot(old)
        canary = "CANARY" + secrets.token_hex(8)
        first = call(text=canary)
        check("old settings: the call works", first["status"] == 200 and first["reply"], first)
        check("old settings: the prompt IS stored (so this check can fail)", on_disk(canary, 20))
        got = call("fail-once")
        check("old settings: one provider error reaches the user", got["status"] >= 500 and got["hits"]["fail-once"] == 1, got)

        boot(new)
        canary = "CANARY" + secrets.token_hex(8)
        now = call(text=canary)
        check("new settings: the virtual key made earlier is the same one", not now["made"] and now["vk"] == first["vk"])
        check("new settings: the call works", now["status"] == 200 and now["reply"])
        check("new settings: a streamed call works", (s := call(text=canary, stream=True))["status"] == 200 and s["reply"])
        got = call("fail")
        limit = factory.GATEWAY_RETRIES + 1
        check(f"new settings: a provider that always fails gets {limit} tries, then an error", got["status"] >= 500 and got["hits"]["fail"] == limit, got)
        for stream in (False, True):
            d("restart", "-t", "0", MOCK)
            time.sleep(1)
            got = call("fail-once", stream=stream)
            check(f"new settings: one provider error is hidden by a retry (stream={stream})", got["status"] == 200 and got["reply"] and got["hits"]["fail-once"] == 2, got)
        got = call("dead-stream", stream=True)
        check("new settings: a reply that stops half-way is ended, not left hanging", got["seconds"] < factory.GATEWAY_IDLE + 15, got)

        check("new settings: the prompt is not stored", not (found := on_disk(canary, 1)), found)  # last: the calls above gave the log time to write

        # the backup made before the live restart: the three database files together, gateway stopped
        d("stop", GW)
        sh("mkdir -p /app/data/bak && cp /app/data/config.db* /app/data/bak/")
        sh("rm -f /app/data/config.db*")
        boot()
        check("backup rehearsal: without the database the key is gone (so this check can fail)", call()["made"])
        d("stop", GW)
        sh("rm -f /app/data/config.db* && cp /app/data/bak/config.db* /app/data/")
        boot()
        back = call()
        check("backup rehearsal: the copied files bring the same key back", not back["made"] and back["vk"] == first["vk"])
    finally:
        clean()
    print(f"{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
