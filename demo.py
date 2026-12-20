# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["aiohttp==3.14.5", "pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""Try it on this computer: one company, two people, no domain, no login service, no AI key. Needs Docker and uv.

  uv run demo.py                                       a stand-in model answers and tells you what happened to your message
  uv run demo.py --base-url https://.../v1 --model M   a real model (OpenAI-compatible); asks for the key, or reads DEMO_MODEL_KEY
  uv run demo.py --check                               start, attack it from the inside, remove, exit 1 if anything got through

Everything is made new and removed again at the end (Ctrl+C); only the downloaded Docker images stay. Its files are in data/demo: your
own companies and .env are not used. The sign-in here is a list of two names, so it listens on 127.0.0.1 only."""
import argparse
import asyncio
import contextlib
import getpass
import http.client
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

os.environ["FACTORY_DOCKER_HOST"] = "local"  # never the server named in .env
os.environ["FACTORY_ALLOW_DEV_AUTH"] = "1"
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "spike")]
from aiohttp import web  # noqa: E402

import admin  # noqa: E402
import factory  # noqa: E402
import librechat  # noqa: E402
import proxy  # noqa: E402

ID, MODEL_BOX, ROOT, LISTEN = "try-me", "fac-try-me-model", HERE / "data" / "demo", 3790
HOST, PEOPLE, STRANGER = f"demo.localhost:{LISTEN}", ["sam.jones@acme.example", "lee.park@acme.example"], "eve@evil.example"
PYTHON = "python:3.12-slim"
# The stand-in model. It shows the end of the key it was called with: the gate put it there, the chat app never had it.
MODEL = r'''
import http.server, json, time
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key = (self.headers.get("authorization") or "")[-4:]
        text = ("I am a stand-in, not a real AI: that is why you needed no key. This is the path your message took:\n\n"
                "1. The **gate** checked who you are and signed you in to your own account.\n"
                "2. The **chat app** saved your message. It has no route to the internet and no AI key.\n"
                "3. The app passed it back to the gate with a throwaway token. The gate swapped that for the real key, ending in `" + key + "`.\n"
                "4. The **model** (me) answered.\n\n"
                "Try this: open `/__demo/` on this address and come back as the other person. They cannot see this chat.")
        self.send_response(200)
        if not b.get("stream"):
            self.send_header("Content-Type", "application/json"); self.end_headers()
            return self.wfile.write(json.dumps({"id": "1", "object": "chat.completion", "created": 1, "model": "stand-in", "choices": [{"index": 0, "finish_reason": "stop",
                "message": {"role": "assistant", "content": "What happened to my message"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode())
        self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        for p in [w + " " for w in text.split(" ")] + [None]:
            d = {"id": "1", "object": "chat.completion.chunk", "created": 1, "model": "stand-in", "choices": [{"index": 0, "delta": {"role": "assistant", "content": p} if p else {}, "finish_reason": None if p else "stop"}]}
            self.wfile.write(b"data: " + json.dumps(d).encode() + b"\n\n"); self.wfile.flush(); time.sleep(0.015)
        self.wfile.write(b"data: [DONE]\n\n")
http.server.ThreadingHTTPServer(("0.0.0.0", 3199), H).serve_forever()
'''


def quiet(*args):
    """One factory command; its printed next steps are for real companies, so they are shown only when it fails."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = factory.main(list(args), root=ROOT)
    if code:
        raise SystemExit(out.getvalue().strip())


def remove():
    factory.docker(["rm", "-fv", MODEL_BOX], check=False)
    if (ROOT / "clients" / ID).exists() or (ROOT / "data" / "clients" / ID).exists():
        quiet("remove-client", ID, "--confirm", ID)


def images():
    for image in (PYTHON, librechat.MONGO, list(librechat.IMAGES.values())[-1]):
        if factory.docker(["image", "inspect", image], check=False).returncode:
            print(f"Downloading {image.split('@')[0]} (only the first time)", flush=True)
            if subprocess.run(["docker", "pull", image]).returncode:
                raise SystemExit("The download failed. Check the internet connection and the free disk space, then run this again.")


def free_port():
    for port in factory.PORTS:
        with socket.socket() as s, contextlib.suppress(OSError):
            s.bind(("127.0.0.1", port))
            return port
    raise SystemExit("No free port between 3200 and 3249.")


def create(key, base_url, model):
    shutil.rmtree(ROOT, ignore_errors=True)
    ROOT.mkdir(parents=True)
    for folder in ("gate", "presets", "skills"):
        shutil.copytree(HERE / folder, ROOT / folder, ignore=shutil.ignore_patterns("__pycache__"))
    state = ROOT / "data" / "clients" / ID / "state.json"
    state.parent.mkdir(parents=True)
    factory.write_atomic(state, json.dumps({"port": free_port()}))
    os.environ["DEMO_MODEL_KEY"] = key
    quiet("new-client", ID, "--app", "librechat", "--name", "Acme Team", "--contact", "help@acme.example", "--hostname", HOST, "--auth", "dev", "--connector",
          "openai-compatible", "--base-url", base_url or f"http://{MODEL_BOX}:3199/v1", "--model", model, "--key-ref", "DEMO_MODEL_KEY",
          *(x for p in PEOPLE for x in ("--allow-email", p)))
    if not base_url:
        factory.docker(["run", "-d", "--name", MODEL_BOX, "--network", f"fac-{ID}-edge", "-e", "SRC", PYTHON, "python", "-c", "import os;exec(os.environ['SRC'])"], env_extra={"SRC": MODEL})
    limit = time.monotonic() + 180
    while factory.status(ROOT, ID)[0] != "running":
        if time.monotonic() > limit:
            raise SystemExit(f"The chat app did not start in 3 minutes. `docker logs fac-{ID}-chat` shows why.")
        time.sleep(1)


def attack(key):
    """Try to get out, from inside the chat app's container. Each line has a control: the same thing where it must work, so a broken test cannot
    look like a safe result. Returns the number of lines that are not OK."""
    chat, gate, port = f"fac-{ID}-chat", f"fac-{ID}-gate", factory.saved_port(ROOT, ID)

    def node(code):
        return factory.docker(["exec", chat, "node", "-e", code], check=False).stdout.decode(errors="replace").strip()

    def python(code):
        return factory.docker(["exec", gate, "python", "-c", code], check=False).stdout.decode(errors="replace").strip()

    def visit(person):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/__gate/health" if person is None else "/", headers={"Host": HOST, **({"X-Factory-Dev-User": person} if person else {})})
        return c.getresponse().status

    def has_key(name):
        return key in factory.docker(["inspect", name]).stdout.decode()

    fetch = "fetch('%s',{headers:{authorization:'Bearer %s'},signal:AbortSignal.timeout(8000)}).then(r=>console.log(r.status),()=>console.log('blocked'))"
    internet = python("import urllib.request as u;print(u.urlopen('https://example.com',timeout=8).status)")
    token = next(x.split("=", 1)[1] for x in json.loads(factory.docker(["inspect", chat]).stdout)[0]["Config"]["Env"] if x.startswith("GATE_MODEL_TOKEN="))
    relay = f"http://{gate}:3129/models"
    lines = [
        ("The chat app cannot reach the internet", node(fetch % ("https://example.com", "x")) == "blocked", "the gate can", internet == "200"),
        ("The chat app does not hold the AI key", not has_key(chat), "the gate does", has_key(gate)),
        ("The model refuses the app without its token", node(fetch % (relay, "wrong")) in ("401", "403"), "its own token is accepted",
         node(fetch % (relay, token)) not in ("401", "403", "blocked", "")),
        ("A person who is not on the list is refused", visit(STRANGER) == 403, "Sam is let in", visit(PEOPLE[0]) in (200, 302)),
    ]
    bad = 0
    for claim, held, control, works in lines:
        word = "OK  " if held and works else "FAIL" if not held else "????"  # ????: the control did not work, so this proves nothing
        bad += word != "OK  "
        print(f"  {word} {claim} ({control}{'' if works else ': NO, so this line proves nothing'})")
    return bad


@web.middleware
async def http_links(request, handler):
    """The portal links to https://<company>; this one is plain HTTP on this computer."""
    response = await handler(request)
    if isinstance(response, web.Response) and response.content_type == "text/html" and response.text:
        response.text = re.sub(r"https://([a-z0-9-]+\.localhost:)", r"http://\1", response.text)
    return response


async def serve():
    await proxy.start(listen=LISTEN, upstream=factory.saved_port(ROOT, ID), public=HOST, log=[], mode="preserve", people=PEOPLE)
    token = secrets.token_urlsafe(32)
    app = admin.make_app(ROOT, token)
    app.middlewares.append(http_links)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    print(f"\nChat:   http://{HOST}   (choose Sam or Lee)")
    try:
        await web.TCPSite(runner, admin.HOST, admin.PORT).start()
        print(f"Admin:  {admin.ORIGIN}/?t={token}   (this link works once)")
    except OSError:
        print(f"Admin:  not started, port {admin.PORT} is in use")
    print("\nCtrl+C stops it and removes everything.", flush=True)
    await asyncio.Event().wait()


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--base-url")
    args.add_argument("--model")
    args.add_argument("--check", action="store_true")
    a = args.parse_args()
    if bool(a.base_url) != bool(a.model):
        args.error("--base-url and --model go together")
    if factory.docker(["version", "--format", "{{.Server.Version}}"], check=False).returncode:
        raise SystemExit("Docker is not running. Start Docker, wait until `docker version` shows a Server part, then run this again.")
    key = (os.environ.get("DEMO_MODEL_KEY") or getpass.getpass("AI key (not shown, not saved to a file): ")) if a.base_url else f"stand-in-{secrets.token_hex(12)}"
    images()
    started = time.monotonic()
    try:
        remove()
        print("Starting one company: a gate, a chat app and its database", flush=True)
        create(key, a.base_url, a.model or "stand-in")
        print(f"Ready in {time.monotonic() - started:.0f} s. Now trying to break out of it:", flush=True)
        bad = attack(key)
        if a.check:
            return 1 if bad else 0
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
    finally:
        print("\nRemoving the demo", flush=True)
        remove()
        shutil.rmtree(ROOT, ignore_errors=True)
    return 0


if __name__ == "__main__":
    with contextlib.suppress(AttributeError):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
