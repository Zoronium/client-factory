# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""Client factory: one gate + one app per client, on a Docker host. The app is Hermes Agent (does work with tools) or LibreChat (chat, with
a private account per person); see librechat.py for the second.

uv run factory.py new-client <id> --name N --hostname H --auth cloudflare-access|clerk|dev --connector C --model M --key-ref K [--contact C] [--app hermes|librechat] ...
uv run factory.py generate <id> [--dry-run] [--force]
uv run factory.py drift <id>
uv run factory.py start|stop|restart <id>
uv run factory.py status [<id>]          (no id = list)
uv run factory.py list
uv run factory.py logs <id> [--tail N] [--gate|--app]
uv run factory.py allow <id> add|remove <email-or-domain> [<more> ...]
uv run factory.py allow <id> add --file <csv-or-list> [--skip-bad] [--invite]   (--invite: Clerk clients only)
uv run factory.py welcome <id>
uv run factory.py check <id>
uv run factory.py doctor
uv run factory.py backup <id> [--keep N]  (data/backups/<id>-<UTC time>.tar.gz: the agent's whole data volume; --keep: older ones go)
uv run factory.py backup --all [--keep N] (every company; a failing one does not stop the rest; exit 1 if any failed)
uv run factory.py backups [<id>]         (list backup files with size and age)
uv run factory.py health [--json]        (one line per company; exit 1 when any has a problem)
uv run factory.py audit [--tail N] [<id>]   (data/audit.jsonl: who changed what, when)
uv run factory.py presets                (presets/<name>.yml: starting points for new-client --preset <name>)
uv run factory.py restore <id> <file> [--confirm <id>] [--from-other <id>]   (client stopped; replaces everything in its volume;
                                                                         a backup of another company needs --from-other <that id>)
uv run factory.py remove-client <id> [--confirm <id>]
uv run factory.py migrate-to-gateway <id> --model <provider/model> --budget N   (move a company onto the shared gateway)
uv run factory.py gateway up|status      (the shared AI gateway: Bifrost on the docker host, provider keys GATEWAY_<PROVIDER>_KEY in .env)
uv run factory.py gateway key <id> [--delete]   (make/update, or delete, a gateway client's virtual key)
uv run factory.py tunnel up|status       (public addresses: one Cloudflare Tunnel to every gate; needs the one-time login in SETUP.md C)
"""

import argparse
import base64
import contextlib
import functools
import hashlib
import io
import json
import math
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import jsonschema
import yaml

import invites
import librechat

ROOT = Path(__file__).resolve().parent
HERMES_IMAGES = {"1.0.3": "nousresearch/hermes-agent@sha256:a573bcc2879965f535d2f4be4dae7165df041f162872afde5ad5d87064682761"}  # v1.0.3's multi-platform digest (amd64 + arm64)
# connector -> (upstream the gate relays to, None = ai.base_url; header the real key goes in; Hermes api_mode)
CONNECTORS = {
    "openai-compatible": (None, "authorization", "chat_completions"),
    "byo": (None, "authorization", "chat_completions"),
    "anthropic": ("https://api.anthropic.com", "x-api-key", "anthropic_messages"),
    "deepseek": ("https://api.deepseek.com/v1", "authorization", "chat_completions"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "authorization", "chat_completions"),
    "openrouter": ("https://openrouter.ai/api/v1", "authorization", "chat_completions"),
    # the shared gateway (see "gateway" below): the key the gate sends is the client's virtual key, as a Bearer token
    "gateway": ("http://fac-gateway:8080/v1", "authorization", "chat_completions"),
}
PORTS = range(3200, 3250)
ALLOW_FILE = "/tmp/factory-allow.json"  # inside the gate container; the gate re-reads it when it changes
OWNED = ("model", "webapp", "terminal", "telemetry", "nous")  # config.yaml keys the factory owns; drift reports changes to them
# features: the names an owner may switch off -> the Hermes toolsets they remove (agent.disabled_toolsets is subtracted last, whatever
# else enables a tool). "search" is web_search on its own: it stays in the model's tool list unless it is named too.
FEATURES = {"terminal": ["terminal"], "file": ["file"], "web": ["web", "search"], "browser": ["browser"], "code_execution": ["code_execution"],
            "image_gen": ["image_gen"], "memory": ["memory"], "skills": ["skills"], "vision": ["vision"], "delegation": ["delegation"],
            "cronjob": ["cronjob"]}
MANAGED_FILE = "managed-config.yaml"  # generated beside config.yaml; start() puts it in the read-only managed volume (lockdown only)


class Refused(Exception):
    pass


class NotUtf8(Refused):
    pass


def read_utf8(path, encoding="utf-8", hint="re-save it as UTF-8 (Notepad: Save As, Encoding UTF-8)"):
    """Text of a file; a file that is not UTF-8 is refused by name (never a traceback, never its content)."""
    try:
        return Path(path).read_text(encoding=encoding)
    except UnicodeDecodeError:
        raise NotUtf8(f"{path} is not UTF-8; {hint}") from None


def write_atomic(path, text):
    """Write a file with LF line ends through a temp file in the same folder, then replace it in one step."""
    path = Path(path)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


# ---------- locks ----------
# One file per company (data/locks/<id>.lock) for changing commands, one (_global) for port allocation and `gateway up`. The CLI, the admin
# UI's threads and a second terminal all go through these, because the factory functions take them themselves. Read-only commands take none.
_held = threading.local()  # {lock path: depth} for this thread: a call chain (restart -> stop + start) re-enters its own lock


def pid_alive(pid):
    """True if a process with this pid is running (Windows: OpenProcess + GetExitCodeProcess; elsewhere: signal 0)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.restype, k.OpenProcess.argtypes = ctypes.c_void_p, [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        k.GetExitCodeProcess.argtypes, k.CloseHandle.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)], [ctypes.c_void_p]
        handle = k.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists, it is just not ours
        try:
            code = ctypes.c_ulong()
            return bool(k.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            k.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def proc_start(pid):
    """When the process began (Windows: GetProcessTimes creation time; Linux: /proc start ticks), or None when unknown. A reused pid differs."""
    try:
        if os.name == "nt":
            import ctypes
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.OpenProcess.restype, k.OpenProcess.argtypes = ctypes.c_void_p, [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            k.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
            k.CloseHandle.argtypes = [ctypes.c_void_p]
            handle = k.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return None
            try:
                times = [ctypes.c_ulonglong() for _ in range(4)]  # creation, exit, kernel, user (FILETIME = 8 bytes each)
                return times[0].value if k.GetProcessTimes(handle, *map(ctypes.byref, times)) else None
            finally:
                k.CloseHandle(handle)
        return int(Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19])
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def _holder(path):
    """(lock body as a dict, young): young = unreadable and written moments ago, so a live holder we cannot name yet."""
    try:
        holder, young = json.loads(path.read_text(encoding="utf-8")), False
    except (OSError, ValueError):
        if not path.exists():
            raise FileNotFoundError from None
        holder, young = {}, True
        with contextlib.suppress(OSError):
            young = time.time() - path.stat().st_mtime < 5
    return (holder if isinstance(holder, dict) else {}), young


def _stale(holder, young):
    """A dead pid, a live pid that began at another time than the holder did (pid reuse), or a leftover nobody can name."""
    pid = holder.get("pid")
    if pid:
        began = proc_start(pid) if holder.get("began") else None
        return not pid_alive(pid) or (began is not None and began != holder["began"])
    return not holder and not young


def _take(path, label, command, wait):
    """Create the lock file (O_EXCL: one winner across threads and processes); a stale holder's file is taken over, a live one refuses.
    Returns the nonce this holder's file carries (release deletes the file only while it still holds it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    nonce = secrets.token_hex(8)
    body = json.dumps({"pid": os.getpid(), "began": proc_start(os.getpid()), "nonce": nonce, "command": command,
                       "since": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}).encode()
    deadline = time.monotonic() + wait
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except PermissionError:  # Windows: the file is being deleted this moment (a reader still holds it open); look again
            if time.monotonic() > deadline + 5:
                raise
            time.sleep(0.02)
            continue
        except FileExistsError:
            try:
                holder, young = _holder(path)
            except FileNotFoundError:
                continue  # released between our two looks
            if _stale(holder, young):
                aside = path.with_name(f"{path.name}.stale-{secrets.token_hex(4)}")
                try:
                    os.rename(path, aside)  # only one taker's rename finds the file: the others get FileNotFoundError and look again
                except OSError:
                    continue
                try:
                    taken = json.loads(aside.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    taken = {}
                if (taken if isinstance(taken, dict) else {}) != holder:  # we moved a new holder's live file (it was made after our look): put it back, and look again
                    with contextlib.suppress(OSError):
                        os.link(aside, path)
                    aside.unlink(missing_ok=True)
                    continue
                aside.unlink(missing_ok=True)
                print(f"{label}: took over a stale lock (left by {holder.get('command', 'an unknown command')}, pid {holder.get('pid', '?')}"
                      f" since {holder.get('since', '?')}, no longer running)")
                continue
            if time.monotonic() >= deadline:
                raise Refused(f"{label} is busy: {holder.get('command', 'another command')} since {holder.get('since', '?')}"
                              f" (pid {holder.get('pid', '?')}); try again when it finishes. If nothing is running and it stays stuck, delete"
                              f" {path.parent.parent.name}/{path.parent.name}/{path.name}") from None
            time.sleep(0.02)
            continue
        try:
            os.write(fd, body)
        except BaseException:
            os.close(fd)
            path.unlink(missing_ok=True)
            raise
        os.close(fd)
        return nonce


def _release(path, nonce):
    """Delete the lock file, but only while it still holds our nonce (a taker may have replaced a lock it judged stale)."""
    for _ in range(50):  # Windows: a reader may hold the file for a moment
        try:
            if json.loads(path.read_text(encoding="utf-8")).get("nonce") == nonce:
                path.unlink()
            return
        except FileNotFoundError:
            return
        except ValueError:
            return  # not our body any more
        except OSError:
            time.sleep(0.02)


@contextlib.contextmanager
def _lock(root, name, label, command, wait):
    path = Path(root) / "data" / "locks" / f"{name}.lock"
    depth = _held.__dict__.setdefault("depth", {})
    if depth.get(str(path)):  # this thread already holds it
        depth[str(path)] += 1
        try:
            yield
        finally:
            depth[str(path)] -= 1
        return
    nonce = _take(path, label, command, wait)
    depth[str(path)] = 1
    try:
        yield
    finally:
        depth.pop(str(path), None)
        _release(path, nonce)


def company_lock(root, client_id, command, wait=0):
    """`with company_lock(root, id, "settings"):` around any change to one company. Refuses at once ("<id> is busy: ...") when another
    thread or process holds it, unless wait seconds are given; re-entrant for the same thread. The factory's own changing functions use it."""
    if not isinstance(client_id, str) or not re.fullmatch(CLIENT_ID, client_id):
        raise Refused(f"client id must match {CLIENT_ID}")
    return _lock(root, client_id, client_id, command, wait)


def global_lock(root, command, wait=15):
    """The factory-wide lock for port allocation and `gateway up`; held briefly, so callers wait a while before refusing."""
    return _lock(root, "_global", "the factory", command, wait)


def locked(command):
    """Decorator: run fn(root, client_id, ...) under that company's lock."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(root, client_id, *args, **kwargs):
            with company_lock(root, client_id, command):
                return fn(root, client_id, *args, **kwargs)
        return inner
    return wrap


# ---------- schema ----------
def obj(required, **properties):
    return {"type": "object", "additionalProperties": False, "required": required, "properties": properties}


def strings(pattern):
    return {"type": "array", "minItems": 1, "uniqueItems": True, "items": {"type": "string", "pattern": pattern}}


CLIENT_ID = r"^[a-z0-9][a-z0-9-]{0,30}$"
ENV_NAME = r"^[A-Z][A-Z0-9_]{2,63}$"  # an environment variable NAME; rejects a pasted key
# Names a client may not use for its secrets: they collide with the factory's own, docker's, ssh's or the proxy settings.
RESERVED_ENV = re.compile(r"^(DOCKER_.*|GATE_.*|HERMES_.*|FACTORY_.*|SSH_.*|PATH|PATHEXT|HOME|USERPROFILE|SYSTEMROOT"
                          r"|HTTP_PROXY|HTTPS_PROXY|NO_PROXY)$", re.IGNORECASE)
HOST_PORT = r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?:[0-9]{1,5}$"
CLOCK = r"([01]\d|2[0-3]):[0-5]\d"
AUTH = obj(
    ["provider"], provider={"enum": ["cloudflare-access", "clerk", "dev"]},
    allowed_emails=strings(r"^[^@\sA-Z*]+@[^@\sA-Z*]+\.[^@\sA-Z*]+$"),
    allowed_domains=strings(r"^[^@\sA-Z*/]+\.[^@\sA-Z*/]+$"),
    cloudflare=obj(["team_domain", "aud"], team_domain={"type": "string", "pattern": r"^https://[a-z0-9.-]+$"},
                   aud={"type": "string", "minLength": 1}),
    clerk=obj(["publishable_key", "secret_key_ref"], publishable_key={"type": "string", "pattern": r"^pk_test_\S+$"},
              secret_key_ref={"type": "string", "pattern": ENV_NAME}, jwt_key_ref={"type": "string", "pattern": ENV_NAME}))
EMAIL = r"^[^@\sA-Z*]+@[^@\sA-Z*]+\.[^@\sA-Z*]+$"
CUSTOM_KEY = r"^[a-z][a-z0-9_]{0,40}$"
CUSTOM_VALUES = {"type": "object", "propertyNames": {"pattern": CUSTOM_KEY},  # one line, 300 characters at most
                 "additionalProperties": {"type": "string", "maxLength": 300, "pattern": r"^[^\x00-\x1f\x7f\u2028\u2029]*$"}}
AUTH["anyOf"] = [{"required": ["allowed_emails"]}, {"required": ["allowed_domains"]}]
SCHEMA = obj(
    ["id", "name", "hostname", "auth", "ai", "egress_allow", "skills", "settings"],
    id={"type": "string", "pattern": CLIENT_ID},
    name={"type": "string", "minLength": 1, "maxLength": 80},
    hermes_version={"enum": list(HERMES_IMAGES)},  # exactly one of these two: it says which app the company has
    librechat_version={"enum": list(librechat.IMAGES)},
    hostname={"type": "string", "pattern": r"^[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]{1,5})?$"},  # port only if not 443
    auth=AUTH,
    ai=obj(["connector", "model"], connector={"enum": list(CONNECTORS)},
           model={"type": "string", "minLength": 1}, key_ref={"type": "string", "pattern": ENV_NAME},
           monthly_budget={"type": "number", "minimum": 0},
           # No user:password@ and no query string, so a credential cannot hide in the URL.
           base_url={"type": "string", "pattern": r"^https?://[^@?#\s/]+(/[^@?#\s]*)?$"}),
    egress_allow={"type": "array", "uniqueItems": True, "items": {"type": "string", "pattern": HOST_PORT}},
    skills={"type": "array", "uniqueItems": True, "items": {"type": "string", "pattern": CLIENT_ID}},
    settings=obj(["tone"], tone={"type": "string", "minLength": 1, "maxLength": 500},
                 # Shown to a refused visitor: "Ask <contact> to add you."
                 contact={"type": "string", "minLength": 1, "maxLength": 120},
                 # LibreChat only: the one-click questions on the start screen
                 starters={"type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": True, "items": {"type": "string", "minLength": 1, "maxLength": 120,
                                                                                                         "pattern": r"^[^\x00-\x1f\x7f]*$"}},
                 working_hours={"type": "string", "pattern": rf"^{CLOCK}-{CLOCK} [A-Za-z0-9_+/-]+$"},
                 # true: staff cannot open or change the agent's settings (read-only managed config + gate refusals); absent = false
                 lockdown={"type": "boolean"}),
)
SCHEMA["properties"]["features"] = obj([], **{name: {"type": "boolean"} for name in FEATURES})  # false = that tool group is not offered
SCHEMA["properties"]["custom"] = obj([], company=CUSTOM_VALUES, people={"type": "object", "propertyNames": {"pattern": EMAIL},
                                                                      "additionalProperties": CUSTOM_VALUES})


def app_of(cfg):
    return "librechat" if "librechat_version" in cfg else "hermes"


def app_roles(cfg):
    """The company's containers besides its gate, fac-<id>-<role>, the one the gate talks to first."""
    return ("chat", "db") if app_of(cfg) == "librechat" else ("hermes",)


def locked_down(cfg):
    return app_of(cfg) == "librechat" or bool(cfg["settings"].get("lockdown"))  # LibreChat: the gate always refuses its admin pages


def data_volume(cfg):
    """(container that writes it, image with tar, path inside, a file every copy of it has)."""
    if app_of(cfg) == "librechat":
        return f"fac-{cfg['id']}-db", librechat.MONGO, "/data/db", "WiredTiger"
    return f"fac-{cfg['id']}-hermes", HERMES_IMAGES[cfg["hermes_version"]], "/opt/data", "config.yaml"


def read_env_file(path):
    if not path.is_file():
        return {}
    text = read_utf8(path, "utf-8-sig", "re-save it as UTF-8 (SETUP.md section A step 3), or run `uv run factory.py doctor`")
    pairs = (line.split("=", 1) for line in text.splitlines()
             if "=" in line and not line.lstrip().startswith("#"))
    return {name.strip(): value.strip().strip("\"'") for name, value in pairs}


def load(root, client_id):
    if not re.fullmatch(CLIENT_ID, client_id):
        raise Refused(f"client id must match {CLIENT_ID}")
    path = root / "clients" / client_id / "client.yml"
    if not path.is_file():
        raise Refused(f"no such file: {path}")
    text = read_utf8(path)
    try:
        cfg = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        raise Refused(f"client.yml is not valid YAML (line {mark.line + 1 if mark else '?'})") from None
    problems = []
    for error in jsonschema.Draft202012Validator(SCHEMA).iter_errors(cfg):
        # Never print the offending value: it may be a pasted key.
        where = ".".join(map(str, error.absolute_path)) or "client.yml"
        if error.validator == "additionalProperties":
            problems.append(f"{where}: unknown keys {sorted(set(error.instance) - set(error.schema['properties']))}")
        else:
            problems.append(f"{where}: breaks rule {error.validator} = {str(error.validator_value)[:80]}")
    if problems:
        raise Refused("\n".join(problems))
    auth, ai = cfg["auth"], cfg["ai"]
    if ("hermes_version" in cfg) == ("librechat_version" in cfg):
        problems.append("exactly one of hermes_version and librechat_version is required (it says which app the company has)")
    elif app_of(cfg) == "librechat":
        if CONNECTORS[ai["connector"]][2] != "chat_completions":
            problems.append(f"ai.connector {ai['connector']} does not work with LibreChat; use the gateway connector with model {ai['connector']}/<model>")
        problems += [f"{key} is for Hermes only: LibreChat has no agent tools; remove it" for key in ("egress_allow", "skills", "features") if cfg.get(key)]
        if (cfg.get("custom") or {}).get("people"):  # they go into the one instruction text that every person's assistant has
            problems.append("custom.people is for Hermes only: in LibreChat anyone could ask the assistant about a colleague's entries; remove it")
        if cfg["settings"].get("lockdown") is False:
            problems.append("settings.lockdown cannot be false for LibreChat: the gate always keeps its admin pages closed")
    elif "starters" in cfg["settings"]:
        problems.append("settings.starters is for LibreChat only; remove it")
    for provider, block in (("cloudflare-access", "cloudflare"), ("clerk", "clerk")):
        if (auth["provider"] == provider) != (block in auth):
            problems.append(f"auth.{block} is required for {provider} and allowed for nothing else")
    if (ai["connector"] in ("openai-compatible", "byo")) != ("base_url" in ai):
        problems.append("ai.base_url is required for openai-compatible and byo, and allowed for nothing else")
    if cfg["id"] != client_id:
        problems.append("id in client.yml must equal the folder name")
    if "monthly_budget" in ai and not math.isfinite(ai["monthly_budget"]):
        problems.append("ai.monthly_budget must be a finite number (not inf or nan)")
    if ai["connector"] == "gateway":  # the gateway holds the provider keys; each client has a virtual key and a budget instead
        if "key_ref" in ai:
            problems.append("ai.key_ref is not used by the gateway connector (the gateway holds the provider keys); remove it")
        if not ai.get("monthly_budget", 0) > 0:
            problems.append("ai.monthly_budget is required for the gateway connector (a number above 0: US dollars per month)")
        if not re.fullmatch(r"[a-z][a-z0-9_-]*/\S+", ai["model"]):
            problems.append("ai.model for the gateway connector is <provider>/<model>, e.g. anthropic/claude-sonnet-4-5")
    elif "key_ref" not in ai:
        problems.append("ai.key_ref is required (the name of the environment variable that holds the model key)")
    clerk_names = auth.get("clerk", {})
    for field, name in (("ai.key_ref", ai.get("key_ref")), ("auth.clerk.secret_key_ref", clerk_names.get("secret_key_ref")),
                        ("auth.clerk.jwt_key_ref", clerk_names.get("jwt_key_ref"))):
        if name and RESERVED_ENV.match(name):  # a name is not a secret, so it may be shown
            problems.append(f"{field}: {name} is reserved (the factory, docker, ssh or the proxy settings use it);"
                            " pick your own name, e.g. CLIENT_A_MODEL_KEY")
    known = {*auth.get("allowed_emails", [])}, {*auth.get("allowed_domains", [])}
    problems += [f"custom.people: {email[:80]} is not on the allow-list (add them with `allow {client_id} add` first)"
                 for email in (cfg.get("custom") or {}).get("people", {}) if email not in known[0] and email.rpartition("@")[2] not in known[1]]
    problems += [f"skill '{name}' is not one of our own: no skills/{name}/SKILL.md"
                 for name in cfg["skills"] if not (root / "skills" / name / "SKILL.md").is_file()]
    if not problems:
        try:
            if urlsplit(ai.get("base_url", "")).port == 0:  # a port over 65535 raises ValueError by itself
                raise ValueError
        except ValueError:
            problems.append("ai.base_url has an invalid port")
    if problems:
        raise Refused("\n".join(problems))
    return cfg


def refs(cfg):
    """Names of the environment variables this client reads secrets from."""
    clerk = (cfg.get("auth") or {}).get("clerk") or {}
    return {(cfg.get("ai") or {}).get("key_ref"), clerk.get("secret_key_ref"), clerk.get("jwt_key_ref")} - {None}


def check_refs(root, cfg):
    for other in root.glob("clients/*/client.yml"):
        if other.parent.name == cfg["id"]:
            continue
        try:
            theirs = refs(yaml.safe_load(read_utf8(other)) or {})
        except (yaml.YAMLError, OSError, Refused, AttributeError, TypeError):  # a broken sibling: name the file, never its content
            print(f"warning: {other} is not a readable client.yml, so it was skipped in the check for shared key names; fix it")
            continue
        shared = refs(cfg) & theirs
        if shared:
            raise Refused(f"client '{other.parent.name}' also uses {sorted(shared)[0]}; give each client its own variable name")


# ---------- presets ----------
PRESET_NAME = r"^[a-z][a-z0-9-]{0,30}$"
_AI, _SET = SCHEMA["properties"]["ai"]["properties"], SCHEMA["properties"]["settings"]["properties"]
PRESET_SCHEMA = obj([], tone=_SET["tone"], starters=_SET["starters"], features=SCHEMA["properties"]["features"], custom=obj([], company=CUSTOM_VALUES),
                    lockdown=_SET["lockdown"], model=_AI["model"], monthly_budget=_AI["monthly_budget"], connector=_AI["connector"])


def list_presets(root):
    """Names of the presets in presets/*.yml (not opened: load_preset says whether one is valid)."""
    return sorted(p.stem for p in (root / "presets").glob("*.yml") if re.fullmatch(PRESET_NAME, p.stem))


def load_preset(root, name):
    """The validated preset as a dict (any of tone, features, custom, lockdown, model, monthly_budget, connector); Refused if bad."""
    if not isinstance(name, str) or not re.fullmatch(PRESET_NAME, name):
        raise Refused(f"preset name must match {PRESET_NAME}")
    path = root / "presets" / f"{name}.yml"
    if not path.is_file():
        raise Refused(f"no such preset: {name} (see `uv run factory.py presets`)")
    try:
        preset = yaml.safe_load(read_utf8(path))
    except yaml.YAMLError:
        raise Refused(f"preset {name} is not valid YAML") from None
    preset = {} if preset is None else preset
    problems = []
    for error in jsonschema.Draft202012Validator(PRESET_SCHEMA).iter_errors(preset):  # never print the offending value
        where = ".".join(map(str, error.absolute_path)) or "preset"
        if error.validator == "additionalProperties":
            problems.append(f"{where}: unknown keys {sorted(set(error.instance) - set(error.schema['properties']))}")
        else:
            problems.append(f"{where}: breaks rule {error.validator} = {str(error.validator_value)[:80]}")
    if not problems and "monthly_budget" in preset and not math.isfinite(preset["monthly_budget"]):
        problems.append("monthly_budget must be a finite number (not inf or nan)")
    if problems:
        raise Refused(f"preset {name} is invalid:\n" + "\n".join(problems))
    return preset


def show_presets(root):
    names = list_presets(root)
    for name in names:
        try:
            p = load_preset(root, name)
            off = sorted(k for k, v in (p.get("features") or {}).items() if v is False)
            print(f"{name}: " + "; ".join([f"tone '{p['tone']}'" if "tone" in p else "default tone", f"off: {', '.join(off)}" if off else "all tools",
                                           *(["lock-down off"] if p.get("lockdown") is False else [])]))
        except Refused as error:
            print(f"{name}: INVALID, {str(error).splitlines()[1] if len(str(error).splitlines()) > 1 else error}")
    if not names:
        print("no presets (presets/<name>.yml)")


# ---------- audit ----------
_audit_warned = False


def audit_event(root, who, command, client_id, outcome, summary=""):
    """Append one JSON line to data/audit.jsonl. Never raises: an unwritable log warns once and the command goes on.
    summary must be short and secret-free (the callers build it from names and counts, never from values)."""
    global _audit_warned
    line = {"time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "who": str(who), "command": str(command), "client": client_id,
            "outcome": outcome if outcome in ("ok", "refused", "failed") else "failed", "summary": " ".join(str(summary).split())[:200]}
    try:
        path = Path(root) / "data" / "audit.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(line) + "\n")  # one write: lines of parallel commands do not mix
    except OSError:
        if not _audit_warned:
            _audit_warned = True
            print("warning: could not write data/audit.jsonl; the command went ahead without an audit line", file=sys.stderr)


def read_audit(root, client_id=None, tail=20):
    """The last `tail` audit entries (dicts, oldest first), optionally of one company; unreadable lines are skipped."""
    path, found = Path(root) / "data" / "audit.jsonl", []
    if path.is_file():
        for text in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                entry = json.loads(text)
            except ValueError:
                continue
            if isinstance(entry, dict) and (client_id is None or entry.get("client") == client_id):
                found.append(entry)
    return found[-tail:]


def show_audit(root, client_id, tail):
    if tail < 1:
        raise Refused("--tail must be a whole number, 1 or more")
    if client_id is not None and not re.fullmatch(CLIENT_ID, client_id):
        raise Refused(f"client id must match {CLIENT_ID}")
    entries = read_audit(root, client_id, tail)
    for e in entries:
        print("  ".join(str(e.get(k) or "-") for k in ("time", "who", "command", "client", "outcome")) + (f"  {e['summary']}" if e.get("summary") else ""))
    if not entries:
        print("no audit entries" + (f" for {client_id}" if client_id else ""))


# ---------- generate ----------
def client_dir(root, client_id):
    return root / "data" / "clients" / client_id


def render(cfg):
    """The files pushed into the app, as {name: text}."""
    if app_of(cfg) == "librechat":
        return {"librechat.yaml": librechat.config(cfg, soul(cfg))}
    ai = cfg["ai"]
    # Every connector goes through the gate's model relay, which holds the real key; Hermes holds only a per-start token.
    model = {"default": ai["model"], "provider": "custom", "base_url": f"http://fac-{cfg['id']}-gate:3129",
             "api_mode": CONNECTORS[ai["connector"]][2], "key_env": "FACTORY_MODEL_KEY"}
    config = {"model": model,
              "webapp": {"enabled": True, "host": "0.0.0.0", "port": 9120, "public_url": f"https://{cfg['hostname']}"},
              "terminal": {"backend": "local", "cwd": "/opt/data/workspace"},
              # No usage statistics, and offer_version so that Hermes does not ask staff about them; no guest account at Nous.
              "telemetry": {"shared_metrics": {"enabled": False, "send": False, "offer_version": 2}}, "nous": {"guest": False}}
    off = [ts for name, toolsets in FEATURES.items() if (cfg.get("features") or {}).get(name) is False for ts in toolsets]
    if off:
        config["agent"] = {"disabled_toolsets": off}
    files = {"config.yaml": "# Generated by factory.py from client.yml.\n" + yaml.safe_dump(config, sort_keys=False),
             "SOUL.md": soul(cfg)}
    if cfg["settings"].get("lockdown"):  # the same owned keys again, as Hermes' managed scope: wins over the agent's own config.yaml
        files[MANAGED_FILE] = ("# Generated by factory.py. Hermes reads this read-only file over the agent's own config.yaml.\n"
                               + yaml.safe_dump(config, sort_keys=False))
    return files


def soul(cfg):
    text = f"# Client instructions\n\nTone: {cfg['settings']['tone']}\n"
    if app_of(cfg) == "librechat":
        text += "\nYou are the assistant of " + cfg["name"] + ". You are talking to {{current_user}}.\n"  # LibreChat fills in the name
    company, people = ((cfg.get("custom") or {}).get(k) or {} for k in ("company", "people"))
    if company:
        text += "\n## Company settings\n\n" + "".join(f"{k}: {v}\n" for k, v in company.items())
    if people:
        text += ("\n## People\n\n" + "Everyone at the company shares this one account, so you cannot know which person is typing unless they"
                 " tell you. These are settings the owner recorded per person (email: key=value; ...):\n\n"
                 + "".join(f"{email}: " + "; ".join(f"{k}={v}" for k, v in kv.items()) + "\n" for email, kv in people.items()))
    return text


def generate(root, client_id, dry_run=False, force=False):
    if dry_run:  # writes nothing: no lock
        return _generate(root, client_id, True, force)
    with company_lock(root, client_id, "generate"):
        return _generate(root, client_id, False, force)


def _generate(root, client_id, dry_run, force):
    cfg = load(root, client_id)
    files = render(cfg)
    client = client_dir(root, client_id)
    if dry_run:
        for name, text in files.items():
            print(f"--- {name}\n{text}")
        return
    if not force and (client / "applied").is_dir():
        edited = [n for n in files if (client / n).is_file() and (client / n).read_text(encoding="utf-8") !=
                  (client / "applied" / n).read_text(encoding="utf-8")]
        if edited:
            raise Refused(f"{', '.join(edited)} edited by hand in data/clients/{client_id}; --force overwrites")
    for base in (client, client / "applied"):
        base.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (base / name).write_text(text, encoding="utf-8", newline="\n")
        if MANAGED_FILE not in files:  # lockdown turned off: no stale managed file
            (base / MANAGED_FILE).unlink(missing_ok=True)
        shutil.rmtree(base / "skills", ignore_errors=True)
        for skill in cfg["skills"]:
            shutil.copytree(root / "skills" / skill, base / "skills" / skill)


# ---------- docker ----------
Done = namedtuple("Done", "returncode stdout stderr", defaults=(b"",))


def docker_host():
    """ssh://<host>, or None for the Docker on this PC (FACTORY_DOCKER_HOST=local)."""
    host = os.environ.get("FACTORY_DOCKER_HOST") or read_env_file(ROOT / ".env").get("FACTORY_DOCKER_HOST")
    return None if host == "local" else host


def reach_hint():
    if not docker_host():
        return "start Docker Desktop on this PC and wait until `docker version` shows a Server part (SETUP.md section P)"
    host = docker_host().removeprefix("ssh://")
    return f"check `ssh {host}` logs in without a password and your user is in the docker group"


# What docker prints when it cannot reach the host (ssh or daemon trouble).
UNREACHABLE = ("cannot connect to the docker daemon", "failed to connect to the docker api", "permission denied", "ssh:", "connection refused", "connection closed",
               "could not resolve", "error during connect", "host key verification")


def hint(args, err):
    """The next step for the commonest docker failures, or ''."""
    low, host = err.lower(), docker_host()
    h = f" -H {host}" if host else ""
    if "port is already allocated" in low:
        return ("\n  next: another container on the docker host already uses that port. Run `uv run factory.py list` to see"
                f" which client has which port, free it (`docker{h} ps` shows who holds it; stop or remove that container), then try again")
    if args[0] == "build":
        return (f"\n  next: run `docker{h} build gate` from the factory folder to see the whole build output,"
                " then fix what it names in the gate/ folder")
    if any(marker in low for marker in UNREACHABLE):
        return f"\n  next: {reach_hint()}"
    return ""


def finish(done, args, check):
    if done.returncode and check:
        err = done.stderr.decode(errors="replace").strip()
        raise Refused(f"docker {' '.join(args[:2])} failed: {err[-300:]}{hint(args, err)}")
    return done


def docker(args, env_extra=None, input=None, check=True, stdout=None, stdin=None):
    """The only place the docker CLI runs. Secrets arrive in env_extra and reach docker as `-e NAME`, never in args.
    stdout/stdin: open binary files to stream into/out of docker (backups), so an archive is never held in memory."""
    env = dict(os.environ)
    # ponytail: the root .env is read from the factory's own folder, not from main()'s root.
    if host := docker_host():
        env["DOCKER_HOST"] = host
    try:
        done = subprocess.run(["docker", *args], env=env | (env_extra or {}), input=input, stdin=stdin,
                              stdout=stdout or subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise Refused("the docker command is not installed on this PC: install the Docker CLI (SETUP.md section A)") from None
    return finish(Done(done.returncode, done.stdout or b"", done.stderr), args, check)


def gate_tag(root):
    files = sorted(p for p in (root / "gate").rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    if not files:
        raise Refused("gate/ is missing or empty")
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(root / "gate").as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return f"factory-gate:{digest.hexdigest()[:12]}"


def need(root, name):
    value = os.environ.get(name) or read_env_file(root / ".env").get(name)
    if not value:
        raise Refused(f"set {name} in the environment or in {root / '.env'}")
    return value


def port_for(root, client_id):
    state = client_dir(root, client_id) / "state.json"
    if state.is_file():
        return json.loads(state.read_text(encoding="utf-8"))["port"]
    with global_lock(root, "port allocation"):  # two companies starting at once must not read the same free port
        if state.is_file():
            return json.loads(state.read_text(encoding="utf-8"))["port"]
        taken = set()
        for p in root.glob("data/clients/*/state.json"):
            with contextlib.suppress(OSError, ValueError, KeyError):  # a state file being replaced or broken holds no port we can know
                taken.add(json.loads(p.read_text(encoding="utf-8"))["port"])
        port = next((p for p in PORTS if p not in taken), None)
        if port is None:
            raise Refused("no free port left in 3200-3249")
        write_atomic(state, json.dumps({"port": port}))  # sticky per client; ponytail: not probed on the docker host
        return port


def read_state(root, client_id):
    state = client_dir(root, client_id) / "state.json"
    return json.loads(state.read_text(encoding="utf-8")) if state.is_file() else {}


def write_state(root, client_id, **changes):
    state = read_state(root, client_id) | changes
    write_atomic(client_dir(root, client_id) / "state.json", json.dumps(state))


def saved_port(root, client_id):
    state = client_dir(root, client_id) / "state.json"
    return json.loads(state.read_text(encoding="utf-8"))["port"] if state.is_file() else None


def start_hermes(root, cfg, client, model_token, tag):
    """Create and start the Hermes container. Returns (its address, secrets for the gate's environment, extra gate config)."""
    client_id, cid, lockdown = cfg["id"], f"fac-{cfg['id']}", locked_down(cfg)
    hermes, gate, internal, volume, managed = (f"{cid}-{x}" for x in ("hermes", "gate", "int", "data", "managed"))
    if lockdown:  # a root-owned volume Hermes gets read-only at /etc/hermes (its managed scope); only this step can write it
        docker(["volume", "create", managed])
        docker(["run", "--rm", "-i", "--user", "0", "--network", "none", "-v", f"{managed}:/etc/hermes", "--entrypoint", "sh",
                HERMES_IMAGES[cfg["hermes_version"]], "-c", "cat > /etc/hermes/config.yaml && chown -R 0:0 /etc/hermes && chmod 755 /etc/hermes"
                " && chmod 644 /etc/hermes/config.yaml"], input=(client / MANAGED_FILE).read_bytes())
    else:  # lockdown was turned off: forget the old managed config (no container uses it now)
        docker(["volume", "rm", managed], check=False)
    # `docker cp dir dest` into an existing folder nests it, so the skills are cleared on the volume first, by a one-off container
    # (Hermes is not running now). Only skills the factory copied before (state.json) or lists now are removed; Hermes' own stay.
    old_skills = sorted(set(read_state(root, client_id).get("skills", [])) | set(cfg["skills"]))
    write_state(root, client_id, skills=old_skills)  # a failure below must not forget what may be on the volume
    script = "mkdir -p /opt/data/skills /opt/data/workspace" + (
        f" && cd /opt/data/skills && rm -rf -- {' '.join(old_skills)}" if old_skills else "")  # names match CLIENT_ID: shell-safe
    docker(["run", "--rm", "--user", "0", "-v", f"{volume}:/opt/data", "--entrypoint", "sh",
            HERMES_IMAGES[cfg["hermes_version"]], "-c", script])
    token = secrets.token_urlsafe(32)
    proxy = f"http://{gate}:3128"
    docker(["create", "--name", hermes, "--restart", "unless-stopped", "--network", internal, "-v", f"{volume}:/opt/data",
            "-e", "HERMES_DASHBOARD_SESSION_TOKEN", "-e", "FACTORY_MODEL_KEY",
            *(["-e", "HERMES_MANAGED=true", "-v", f"{managed}:/etc/hermes:ro"] if lockdown else []),
            *[x for n in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy") for x in ("-e", f"{n}={proxy}")],
            *[x for n in ("NO_PROXY", "no_proxy") for x in ("-e", f"{n}=localhost,127.0.0.1,{gate}")], HERMES_IMAGES[cfg["hermes_version"]], "gateway", "run"],
           env_extra={"HERMES_DASHBOARD_SESSION_TOKEN": token, "FACTORY_MODEL_KEY": model_token})
    for name in ("config.yaml", "SOUL.md"):
        docker(["cp", str(client / name), f"{hermes}:/opt/data/{name}"])
    if cfg["skills"]:  # "dir/." copies the contents: skills/<name>/ lands in /opt/data/skills/<name>/
        docker(["cp", f"{client / 'skills'}{os.sep}.", f"{hermes}:/opt/data/skills"])
    write_state(root, client_id, skills=list(cfg["skills"]))
    docker(["start", hermes])
    return f"http://{hermes}:9120", {"GATE_HERMES_TOKEN": token}, {}


def start_librechat(root, cfg, client, model_token, tag):
    """The same for LibreChat and its database."""
    cid = f"fac-{cfg['id']}"
    chat, db, gate = f"{cid}-chat", f"{cid}-db", f"{cid}-gate"
    pem = docker(["run", "--rm", "--network", "none", "--log-driver", "none", tag, "python", "/app/oidc.py", gate]).stdout.decode()  # key + certificate, in memory only
    if "PRIVATE KEY" not in pem or "BEGIN CERTIFICATE" not in pem:
        raise Refused("the gate image did not make a certificate; run the same command again")
    client_secret = secrets.token_urlsafe(32)
    docker(["create", "--name", db, "--restart", "unless-stopped", "--network", f"{cid}-int", "-v", f"{cid}-data:/data/db", librechat.MONGO,
            "mongod", "--bind_ip_all", "--quiet", "--wiredTigerCacheSizeGB", "0.25"])  # its default cache is half the computer's memory, per company
    docker(["start", db])
    env = librechat.environment(cfg, model_token, client_secret, sign_out=cfg["auth"]["provider"] != "dev")
    docker(["create", "--name", chat, "--restart", "unless-stopped", "--network", f"{cid}-int", *(x for name in env for x in ("-e", name)),
            librechat.IMAGES[cfg["librechat_version"]]], env_extra=env)
    with tempfile.TemporaryDirectory() as folder:
        ca = Path(folder) / "gate-ca.pem"  # the certificate only; LibreChat trusts the gate by it
        ca.write_text(pem[pem.index("-----BEGIN CERTIFICATE"):], encoding="ascii", newline="\n")
        docker(["cp", str(ca), f"{chat}:{librechat.CA_FILE}"])
    docker(["cp", str(client / "librechat.yaml"), f"{chat}:{librechat.CONFIG_FILE}"])
    docker(["start", chat])
    return (f"http://{chat}:{librechat.PORT}", {"GATE_OIDC_PEM": pem, "GATE_OIDC_SECRET": client_secret},
            {"app": "librechat", "oidc": {"host": gate, "port": librechat.OIDC_PORT}})


def require_generated(root, cfg):
    """Refuse a start whose generated files are not what client.yml and this factory would write now."""
    client = client_dir(root, cfg["id"])
    for name, text in render(cfg).items():
        if any(not (base / name).is_file() or (base / name).read_text(encoding="utf-8") != text
               for base in (client, client / "applied")):
            raise Refused(f"run `factory.py generate {cfg['id']}` first: client.yml or the factory changed")
    check_refs(root, cfg)


@locked("start")
def start(root, client_id, warn=True):
    cfg = load(root, client_id)
    client = client_dir(root, client_id)
    require_generated(root, cfg)
    ai, auth = cfg["ai"], cfg["auth"]
    gateway = ai["connector"] == "gateway"
    key_env = "GATE_GATEWAY_VK" if gateway else ai["key_ref"]
    if gateway:  # the client's virtual key: asked from the gateway now, held in memory, handed to the gate's environment only
        require_gateway_net()
        with gateway_api(root) as api:
            model_key = ensure_vk(api, cfg)
    else:
        model_key = need(root, ai["key_ref"])
    gate_secrets, clerk = {}, auth.get("clerk")
    if clerk:
        secret = gate_secrets[clerk["secret_key_ref"]] = need(root, clerk["secret_key_ref"])
        if not secret.startswith("sk_test_"):
            raise Refused(f"{clerk['secret_key_ref']} must hold a Clerk development key (sk_test_...)")
        if clerk.get("jwt_key_ref"):
            gate_secrets[clerk["jwt_key_ref"]] = need(root, clerk["jwt_key_ref"])
    if auth["provider"] == "dev" and os.environ.get("FACTORY_ALLOW_DEV_AUTH") != "1":
        raise Refused("the dev auth provider needs FACTORY_ALLOW_DEV_AUTH=1 in the factory's environment")
    port = port_for(root, client_id)
    tag = gate_tag(root)
    if docker(["image", "inspect", tag], check=False).returncode:
        docker(["build", "-t", tag, str(root / "gate")])
    cid = f"fac-{client_id}"
    gate, internal, edge = f"{cid}-gate", f"{cid}-int", f"{cid}-edge"
    lockdown, chat, model_token = locked_down(cfg), app_of(cfg) == "librechat", secrets.token_urlsafe(32)  # tokens: memory only, shared by the containers
    for network, flags in ((internal, ["--internal"]), (edge, [])):
        if docker(["network", "inspect", network], check=False).returncode:
            docker(["network", "create", *flags, network])
    docker(["volume", "create", f"{cid}-data"])
    if warn:
        warn_signout(client_id)
    if chat:  # rm -f kills: let the database write its last changes first
        docker(["stop", "-t", "30", f"{cid}-db"], check=False)
    docker(["rm", "-fv", gate, *(f"{cid}-{role}" for role in app_roles(cfg))], check=False)  # -v: unnamed volumes only (MongoDB's image makes one)
    upstream, app_secrets, app_config = (start_librechat if chat else start_hermes)(root, cfg, client, model_token, tag)
    gate_config = {"hostname": cfg["hostname"], "upstream": upstream, "provider": auth["provider"], **app_config,
                   "client_name": cfg["name"], **({"contact": cfg["settings"]["contact"]} if "contact" in cfg["settings"] else {}),
                   "allowed_emails": auth.get("allowed_emails", []), "allowed_domains": auth.get("allowed_domains", []),
                   **({"lockdown": True} if lockdown else {}),
                   "egress_allow": cfg["egress_allow"], "listen_port": 8080, "egress_port": 3128, "allow_file": ALLOW_FILE,
                   "model": {"upstream": (CONNECTORS[ai["connector"]][0] or ai["base_url"]).rstrip("/"), "key_env": key_env,
                             "header": CONNECTORS[ai["connector"]][1], "port": 3129}}
    if "cloudflare" in auth:
        gate_config["cloudflare"] = auth["cloudflare"]
    if clerk:
        gate_config["clerk"] = {"publishable_key": clerk["publishable_key"], "secret_key_env": clerk["secret_key_ref"],
                                "jwt_key_env": clerk.get("jwt_key_ref")}
    docker(["create", "--name", gate, "--restart", "unless-stopped", "--network", edge, "-p", f"127.0.0.1:{port}:8080",
            "-e", f"GATE_CONFIG={json.dumps(gate_config, separators=(',', ':'))}", *(x for name in app_secrets for x in ("-e", name)),
            "-e", "GATE_MODEL_TOKEN", "-e", key_env,
            *[x for name in gate_secrets for x in ("-e", name)],
            *(["-e", "FACTORY_ALLOW_DEV_AUTH=1"] if auth["provider"] == "dev" else []), tag],
           env_extra={**app_secrets, "GATE_MODEL_TOKEN": model_token, key_env: model_key, **gate_secrets})
    push_allow(root, cfg, gate)
    docker(["network", "connect", internal, gate])
    if gateway:
        docker(["network", "connect", GATEWAY_NET, gate])
    # The public address survives a restart, but never for the test login: the tunnel keeps sending it visitors until the next `tunnel up`.
    if not tunnel_private(cfg) and not docker(["network", "inspect", TUNNEL_NET], check=False).returncode:
        docker(["network", "connect", TUNNEL_NET, gate])
    docker(["start", gate])
    (client / "creating").unlink(missing_ok=True)  # an interrupted new-client is finished now
    return port


def push_allow(root, cfg, gate):
    """Write the client's current allow-lists to data/clients/<id>/allow.json and copy them into the gate container."""
    auth, path = cfg["auth"], client_dir(root, cfg["id"]) / "allow.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"allowed_emails": auth.get("allowed_emails", []), "allowed_domains": auth.get("allowed_domains", [])}),
                    encoding="utf-8")
    docker(["cp", str(path), f"{gate}:{ALLOW_FILE}"])


def gate_state(client_id):
    """"stopped", "live" (running and re-reads its allow file) or "old" (running, but started before the allow file existed)."""
    name = f"fac-{client_id}-gate"
    done = docker(["inspect", "-f", "{{.State.Running}}", name], check=False)
    if done.returncode:
        err = done.stderr.decode(errors="replace").strip()
        if "no such object" in err.lower() or "no such container" in err.lower():
            return "stopped"
        raise Refused(f"cannot tell whether {name} is running: {err[-200:] or 'docker gave no answer'}\n  next: {reach_hint()}")
    if done.stdout.strip() != b"true":
        return "stopped"
    try:  # the environment holds secrets: it is only searched, never printed
        env = json.loads(docker(["inspect", "-f", "{{json .Config.Env}}", name], check=False).stdout or b"[]")
    except ValueError:
        env = []
    config = next((e for e in env if e.startswith("GATE_CONFIG=")), "")
    return "live" if '"allow_file"' in config else "old"


def warn_signout(client_id):
    if gate_state(client_id) != "stopped":
        if container_states(f"fac-{client_id}-chat"):
            print("warning: the assistant is away for a few seconds; people are signed in again by themselves")
            return
        print(f"warning: this signs everyone out, and settings changed inside the agent since the last start are reset"
              f" (see them first with `uv run factory.py drift {client_id}`)")


@locked("stop")
def stop(root, client_id):
    cfg = load(root, client_id)
    return docker(["stop", *(f"fac-{client_id}-{role}" for role in ("gate", *app_roles(cfg)))], check=False).returncode == 0


@locked("restart")
def restart(root, client_id):
    require_generated(root, load(root, client_id))  # before the stop: a refusal must leave a running company running
    warn_signout(client_id)
    print(f"{client_id} {'stopped' if stop(root, client_id) else 'was not running'}")
    print(f"{client_id} listening on the docker host at 127.0.0.1:{start(root, client_id, warn=False)}")


# Run inside the gate container: gate health, an unauthenticated request (must be refused), and whether the app behind it has finished
# starting (its own status page answers 503, or nothing, until then).
PROBE = ("import http.client,sys\n"
         "def get(host,port,p,h):\n"
         " try:\n  c=http.client.HTTPConnection(host,port,timeout=5);c.request('GET',p,headers=h);return c.getresponse().status\n"
         " except OSError:\n  return 0\n"
         "print(get('127.0.0.1',8080,'/__gate/health',{}),get('127.0.0.1',8080,'/',{'Host':sys.argv[1]}),"
         "get(sys.argv[2],int(sys.argv[3]),sys.argv[4],{'Host':sys.argv[1]}))")
APP_PROBE = {"hermes": ("9120", "/api/status"), "librechat": (str(librechat.PORT), "/readyz")}


def container_states(prefix):
    """{container name: state} for every container whose name starts with prefix, from one `docker ps` (also proves docker is reachable)."""
    done = docker(["ps", "-a", "--filter", f"name=^{prefix}", "--format", "{{.Names}}\t{{.State}}"])
    pairs = (line.strip().split("\t") for line in done.stdout.decode(errors="replace").splitlines())
    return {pair[0]: pair[1] for pair in pairs if len(pair) == 2}


def status(root, client_id, states=None):
    """(state text, port). states: container_states() the caller already has (list asks once for all clients)."""
    cfg = load(root, client_id)
    port = saved_port(root, client_id)
    states = container_states(f"fac-{client_id}-") if states is None else states
    up = {role: states.get(f"fac-{client_id}-{role}") == "running" for role in (*app_roles(cfg), "gate")}  # exact names: ids may prefix each other
    if not any(up.values()):
        return "stopped", port
    if not all(up.values()):
        return f"unhealthy: {[role for role in up if not up[role]][0]} is not running", port
    done = docker(["exec", f"fac-{client_id}-gate", "python", "-c", PROBE, cfg["hostname"],
                   f"fac-{client_id}-{app_roles(cfg)[0]}", *APP_PROBE[app_of(cfg)]], check=False)
    got = done.stdout.decode(errors="replace").split()
    if done.returncode or len(got) != 3 or got[0] != "200" or got[1] not in ("401", "302"):
        return f"unhealthy: gate answered {' '.join(got[:2]) or 'nothing'} (want 200, then 401 or 302)", port
    if got[2] != "200":
        return f"starting: {'LibreChat' if app_of(cfg) == 'librechat' else 'Hermes'} answered {got[2]}", port
    return "running", port


# ---------- drift ----------
def key_changes(before, after, path):
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys(), key=str):
            yield from key_changes(before.get(key), after.get(key), f"{path}.{key}")
    elif before != after:
        yield path  # key path only: values may be secrets


def off_toolsets(config):
    agent = config.get("agent")
    return (agent.get("disabled_toolsets") if isinstance(agent, dict) else None) or []


def read_back(place):
    done = docker(["cp", place, "-"], check=False)
    if done.returncode:
        return None
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
        return tar.extractfile(tar.getmembers()[0]).read().decode("utf-8", errors="replace")


def drift(root, client_id):
    """[(kind, message)]: "changed" = a factory-owned setting differs; "added" = something Hermes added (informational)."""
    cfg = load(root, client_id)
    applied = client_dir(root, client_id) / "applied"
    if not applied.is_dir():
        raise Refused("not generated yet")
    if docker(["inspect", f"fac-{client_id}-{app_roles(cfg)[0]}"], check=False).returncode:
        raise Refused("not created yet")
    if app_of(cfg) == "librechat":  # one settings file, which nothing inside LibreChat writes
        same = read_back(f"fac-{client_id}-chat:{librechat.CONFIG_FILE}") == (applied / "librechat.yaml").read_text(encoding="utf-8")
        return [] if same else [("changed", "librechat.yaml: text changed or missing")]
    found = []
    text = read_back(f"fac-{client_id}-hermes:/opt/data/config.yaml")
    try:
        live = yaml.safe_load(text) if text is not None else None
    except yaml.YAMLError:
        live = None
    if not isinstance(live, dict):
        found.append(("changed", "config.yaml: missing or not readable"))
    else:
        want = yaml.safe_load((applied / "config.yaml").read_text(encoding="utf-8"))
        found += [("changed", f"config.yaml: {path} changed") for key in OWNED
                  for path in key_changes(want.get(key), live.get(key), key)]
        found += [("added", f"config.yaml: key '{key}' added") for key in live if key not in OWNED and not (key == "agent" and off_toolsets(want))]
        if off_toolsets(want) != off_toolsets(live):
            found.append(("changed", "config.yaml: agent.disabled_toolsets changed"))
    if read_back(f"fac-{client_id}-hermes:/opt/data/SOUL.md") != (applied / "SOUL.md").read_text(encoding="utf-8"):
        found.append(("changed", "SOUL.md: text changed or missing"))
    return found


# ---------- backup, restore ----------
def archive_names(path, marker="config.yaml"):
    """Member names of a .tar.gz; an archive that cannot be read is refused by name."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            names = tar.getnames()
    except (tarfile.TarError, EOFError, OSError, zlib.error):
        raise Refused(f"{path} is not a readable .tar.gz archive") from None
    if not {f"./{marker}", marker} & set(names):
        raise Refused(f"{path} has no {marker}, so it is not a backup of this kind of company (Hermes and LibreChat backups cannot be mixed),"
                      " or the company was never started")
    return names


BACKUP_FILE = re.compile(r"^(?P<id>[a-z0-9][a-z0-9-]{0,30})-(?P<time>\d{8}-\d{6})(?:-(?P<n>[2-9]|[1-9]\d+))?\.tar\.gz$")


def list_backups(root, client_id=None):
    """[(path, client_id, size, created)] newest first, from data/backups/<id>-<UTC time>.tar.gz; created is read from the name (UTC)."""
    found = []
    for path in (root / "data" / "backups").glob("*.tar.gz"):
        match = BACKUP_FILE.match(path.name)
        if match and (client_id is None or match["id"] == client_id) and path.is_file():  # exact id: "a" never matches "a-b"
            created = datetime.strptime(match["time"], "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc)
            found.append((path, match["id"], path.stat().st_size, created))
    return sorted(found, key=lambda f: (f[3], int(BACKUP_FILE.match(f[0].name)["n"] or 1)), reverse=True)


def prune_backups(root, client_id, keep, latest):
    """Delete this company's backups beyond the newest `keep` (1 or more); `latest` (the one just made) is never deleted."""
    if keep < 1:
        raise Refused("--keep must be a whole number, 1 or more")
    gone = []
    for path, *_ in list_backups(root, client_id)[keep:]:
        if path != latest:
            try:
                path.unlink()
                gone.append(path)
            except OSError:
                print(f"warning: could not delete {path.name}")
    return gone


def age_text(created, now=None):
    seconds = int(((now or datetime.now(timezone.utc)) - created).total_seconds())
    return f"{seconds // 86400}d" if seconds >= 86400 else f"{seconds // 3600}h" if seconds >= 3600 else f"{max(seconds, 0) // 60}m"


def show_backups(root, client_id):
    if client_id is not None and not re.fullmatch(CLIENT_ID, client_id):
        raise Refused(f"client id must match {CLIENT_ID}")
    found = list_backups(root, client_id)
    for path, cid, size, created in found:
        print(f"{cid}  {path.name}  {size} bytes  {age_text(created)} old")
    if not found:
        print("no backups" + (f" of {client_id}" if client_id else "") + " in data/backups")


def backup_all(root, keep=None):
    """Back up every company; one failing does not stop the others. Returns [(client id, path or None, error text or None)]."""
    if keep is not None and keep < 1:
        raise Refused("--keep must be a whole number, 1 or more")
    ids, results = sorted(p.parent.name for p in root.glob("clients/*/client.yml")), []
    for client_id in ids:
        try:
            final = backup(root, client_id, keep)
            results.append((client_id, final, None))
            print(f"{client_id}: backup {final.name} ({final.stat().st_size} bytes)")
        except Exception as error:  # ponytail: any failure of one company is reported by its first line (Refused text is secret-free) or its type
            text = str(error).splitlines()[0] if isinstance(error, Refused) and str(error) else type(error).__name__
            results.append((client_id, None, text))
            print(f"{client_id}: FAILED {text}")
    bad = sum(1 for r in results if r[2])
    print(f"{len(results) - bad} backed up, {bad} failed" if results else "no clients to back up")
    return results


@locked("backup")
def backup(root, client_id, keep=None):
    """Write data/backups/<id>-<UTC time>.tar.gz of the data volume; returns the path. keep: then delete this company's older ones beyond N."""
    if keep is not None and keep < 1:
        raise Refused("--keep must be a whole number, 1 or more")
    cfg = load(root, client_id)
    volume, (writer, image, inside, marker) = f"fac-{client_id}-data", data_volume(cfg)
    args = ["volume", "inspect", volume]
    done = docker(args, check=False)
    if done.returncode and "no such volume" in done.stderr.decode(errors="replace").lower():
        raise Refused(f"volume {volume} does not exist, so there is nothing to back up (run `uv run factory.py start {client_id}` first)")
    finish(done, args, True)  # anything else: docker unreachable
    folder = root / "data" / "backups"
    folder.mkdir(parents=True, exist_ok=True)
    stamp, n = f"{client_id}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}", 1
    while (final := folder / (f"{stamp}.tar.gz" if n == 1 else f"{stamp}-{n}.tar.gz")).exists():
        n += 1  # a second backup in the same second gets -2, -3 ...: never an overwrite
    temp = final.with_name(".tmp-" + final.name)
    # Paused (not stopped) while copied: chats stay, and a database and its journal are not read at different moments.
    pause, stuck = container_states(writer).get(writer) == "running", ""
    try:
        if pause:
            docker(["pause", writer])
        try:
            with open(temp, "wb") as out:  # streamed straight to disk
                docker(["run", "--rm", "--network", "none", "--user", "0", "-v", f"{volume}:{inside}:ro", "--entrypoint", "tar",
                        image, "-C", inside, "-czf", "-", "."], stdout=out)
        finally:
            if pause and docker(["unpause", writer], check=False).returncode:
                stuck = f"{writer} is still PAUSED: run `docker unpause {writer}` (or restart {client_id})"
        archive_names(temp, marker)
        os.replace(temp, final)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        if stuck:
            print(stuck, file=sys.stderr)
        raise
    if keep is not None and (gone := prune_backups(root, client_id, keep, final)):
        print(f"deleted {len(gone)} older backup(s) of {client_id}, keeping the newest {keep}")
    if stuck:  # the archive is fine and kept; the failure must still be loud
        raise Refused(f"{stuck}\n  the backup {final.name} was saved")
    return final


def unsafe(name):
    return name.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", name) or ".." in re.split(r"[\\/]", name)


def member_problem(path):
    """The kind of dangerous member in a .tar.gz (restore runs tar as root and keeps modes), or None; never file contents."""
    with tarfile.open(path, "r:gz") as tar:
        for m in tar:
            if m.isdev() or m.isfifo():
                return "a device or fifo member"
            if m.mode & 0o6000:
                return "a setuid or setgid member"
            if m.issym() or m.islnk():
                if m.linkname.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", m.linkname) or ".." in re.split(r"[\\/]", m.linkname):
                    return "a link with an absolute or '..' target"


@locked("restore")
def restore(root, client_id, file, confirm=None, from_other=None):
    """Replace everything in the client's data volume with a backup; the client must be stopped.
    A backup file named for another company is refused unless from_other names that company (--from-other <id>)."""
    cfg = load(root, client_id)
    path = Path(file)
    if not path.is_file():
        raise Refused(f"no such file: {path}")
    named = BACKUP_FILE.match(path.name)
    if named and named["id"] != client_id and from_other != named["id"]:
        raise Refused(f"{path.name} is a backup of '{named['id']}', not '{client_id}'; to restore it into {client_id} anyway add"
                      f" --from-other {named['id']}; nothing changed")
    if from_other and not (named and named["id"] == from_other):
        raise Refused(f"--from-other {from_other[:40]} does not match the company id in the file name {path.name}; nothing changed")
    _, image, inside, marker = data_volume(cfg)
    if bad := [name for name in archive_names(path, marker) if unsafe(name)]:
        raise Refused(f"{path} has an unsafe member name ({bad[0][:80]}); not restoring it")
    try:
        problem = member_problem(path)
    except (tarfile.TarError, EOFError, OSError, zlib.error):
        raise Refused(f"{path} is not a readable .tar.gz archive") from None
    if problem:
        raise Refused(f"{path} has {problem}; not restoring it")
    volume = f"fac-{client_id}-data"
    active = [name for name, state in container_states(f"fac-{client_id}-").items()
              if name in [f"fac-{client_id}-{role}" for role in ("gate", *app_roles(cfg))] and state in ("running", "restarting", "paused")]
    if active:
        raise Refused(f"{', '.join(sorted(active))} still running: run `uv run factory.py stop {client_id}` first")
    print(f"will replace ALL files in volume {volume} with the contents of {path}; what is there now is lost (irreversible)")
    if (confirm if confirm is not None else input(f"type the id ({client_id}) to confirm: ").strip()) != client_id:
        raise Refused("not confirmed; nothing changed")
    docker(["volume", "create", volume])
    try:
        with open(path, "rb") as source:
            docker(["run", "--rm", "-i", "--network", "none", "--user", "0", "-v", f"{volume}:{inside}", "--entrypoint", "sh",
                    image, "-c", f"find {inside} -mindepth 1 -delete && tar -C {inside} -xzf -"], stdin=source)
    except Refused as error:
        raise Refused(f"{error}\n  the volume may be half-written: run the same restore again (the backup file is untouched)") from None
    print(f"restored {client_id} from {path}\n  next: uv run factory.py start {client_id}")


# ---------- remove ----------
def is_link(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def guard(root, path):
    """The resolved path, only if it is a real (not linked) direct child of clients/ or data/clients/."""
    path = Path(path).absolute()
    if is_link(path) or path.resolve() != path:
        raise Refused(f"refusing to delete {path}: it is a symlink or junction, or its path goes through one or through '..'")
    resolved = path.resolve()
    if resolved.parent not in [(root / "clients").resolve(), (root / "data" / "clients").resolve()]:
        raise Refused("refusing to delete a path outside clients/ and data/clients/")
    return resolved


MISSING = re.compile(r"no such (container|network|volume)|network \S+ not found", re.IGNORECASE)  # already gone: fine


@locked("remove-client")
def remove_client(root, client_id, confirm=None):
    paths = [guard(root, root / base / client_id) for base in ("clients", "data/clients")]
    if not any(p.exists() for p in paths):  # run twice: the second time there is nothing left to do
        print(f"{client_id} is already removed (no folders left); nothing to do")
        return
    try:  # read leniently: a broken client.yml must still be removable
        raw = yaml.safe_load(read_utf8(paths[0] / "client.yml"))
    except (OSError, yaml.YAMLError, Refused):
        raw = None
    raw = raw if isinstance(raw, dict) else {}
    ai_raw = raw.get("ai") if isinstance(raw.get("ai"), dict) else {}
    gateway = ai_raw.get("connector") == "gateway"
    cid = f"fac-{client_id}"
    roles = ("gate", "hermes", "chat", "db")  # all, whatever client.yml says: it may be broken, and one that does not exist is fine
    print(f"will remove: containers {', '.join(f'{cid}-{role}' for role in roles)}; networks {cid}-int, {cid}-edge; volumes {cid}-data (all its files; keep the chats first with `uv run factory.py backup {client_id}`) and {cid}-managed")
    print("will delete: " + ", ".join(str(p) for p in paths if p.exists()))
    if (confirm if confirm is not None else input(f"type the id ({client_id}) to confirm: ").strip()) != client_id:
        raise Refused("not confirmed; nothing removed")
    done = docker(["version", "--format", "{{.Server.Version}}"], check=False)
    if done.returncode:  # without this, "no such container" and "cannot reach docker" would look the same
        raise Refused(f"docker is not reachable, so nothing was removed (folders kept)\n  next: {reach_hint()}")
    for args in (["rm", "-fv", *(f"{cid}-{role}" for role in roles)], ["network", "rm", f"{cid}-int", f"{cid}-edge"], ["volume", "rm", f"{cid}-data", f"{cid}-managed"]):
        done = docker(args, check=False)
        lines = [line.strip() for line in done.stderr.decode(errors="replace").splitlines() if line.strip()]
        gone = any(MISSING.search(line) for line in lines)
        # Newer docker CLIs add a bare "exit status 1" after the daemon's messages: noise only when something was already gone.
        errors = [line for line in lines if not MISSING.search(line) and not (gone and re.fullmatch(r"exit status \d+", line))]
        if done.returncode and (errors or not gone):
            raise Refused(f"docker {' '.join(args[:2])} failed: {(errors[0] if errors else 'no message')[-200:]}\n  folders kept; docker objects may be"
                          f" partly removed. Fix the cause, then run remove-client {client_id} again")
    vk_failed = False
    if gateway:  # best effort: a gateway that is down must not stop the removal
        try:
            with gateway_api(root) as api:
                found = next((v for v in list_vks(api) if v["name"] == vk_name(client_id)), None)
                if found:
                    api.call("DELETE", f"{VK_PATH}/{found['id']}")
            print(f"deleted the gateway virtual key {vk_name(client_id)}" if found else f"the gateway has no virtual key {vk_name(client_id)}")
        except Refused as error:
            vk_failed = True
            print(f"warning: the gateway virtual key {vk_name(client_id)} was NOT deleted: {str(error).splitlines()[0]}")
    stuck = []
    for path in paths:
        if path.exists():
            shutil.rmtree(path, onexc=lambda func, name, exc: stuck.append(str(name)))
    if stuck:
        raise Refused(f"docker objects are removed, but these could not be deleted: {', '.join(dict.fromkeys(stuck))}"
                      " (close programs using them, delete them by hand, then do the list below)")
    print(f"removed {client_id}")
    auth = raw.get("auth") if isinstance(raw.get("auth"), dict) else {}
    host, provider = raw.get("hostname") or "<hostname>", auth.get("provider")
    try:
        names = sorted(refs(raw))
    except AttributeError:  # a broken client.yml with odd types
        names = []
    key_ref = ai_raw.get("key_ref")
    print("Still to do by hand (the factory cannot reach these):")
    print(f"  - Delete the tunnel route for {host} (Cloudflare Zero Trust -> Networks -> Tunnels).")
    print(f"  - The DNS record for {host} stays in Cloudflare (the factory never deletes one): delete it there if it is not needed. Run"
          " `uv run factory.py tunnel up` to take the company out of the factory's tunnel; remove-client runs nothing about it by itself.")
    if provider == "cloudflare-access":
        print(f"  - Delete the Access application for {host} (Zero Trust -> Access -> Applications).")
    elif provider == "clerk":
        print(f"  - Delete the Clerk application \"{raw.get('name', client_id)}\" in the Clerk dashboard.")
    else:
        print("  - Delete the Access application or Clerk application, if one was made for this client.")
    if vk_failed:
        print(f"  - Delete the gateway virtual key: when the gateway is back, run `uv run factory.py gateway key {client_id} --delete`.")
    elif not gateway:
        print(f"  - Revoke the model key held in {key_ref or '<key_ref>'} where you issued it (provider or gateway), and delete that line from .env.")
    others = [n for n in names if n != key_ref]
    if others:
        print(f"  - Also delete these lines from .env: {', '.join(others)}.")


# ---------- gateway ----------
# One shared Bifrost container holds the provider keys. Each client has a virtual key (name fac-<id>) with a monthly budget;
# its gate sends that key as the "model key". Only the factory talks to the admin API, through an SSH tunnel, and the key is never stored.
GATEWAY, GATEWAY_NET, GATEWAY_VOLUME = "fac-gateway", "fac-gateway-net", "fac-gateway-data"
GATEWAY_IMAGE = "maximhq/bifrost:v2.9.1"
GATEWAY_PORT = 3290  # published on the docker host's 127.0.0.1 only
GATEWAY_PROVIDERS = ("openai", "anthropic", "gemini", "openrouter", "groq", "mistral", "xai", "deepseek")  # key in GATEWAY_<NAME>_KEY
# A provider that answers with an error is asked again (GATEWAY_RETRIES more times); a reply that goes silent half-way for GATEWAY_IDLE s (a
# model that thinks may be silent for long) is ended. Bifrost does not retry a call that never begins to answer: the gate's model relay does. Checked by spike/gateway_private.py.
GATEWAY_RETRIES, GATEWAY_IDLE = 2, 120
GATEWAY_NEXT = "next: run `uv run factory.py gateway up`, then `uv run factory.py gateway status`"
VK_PATH = "/api/governance/virtual-keys"


def vk_name(client_id):
    return f"fac-{client_id}"


def gateway_keys(root):
    """{provider: key} for every GATEWAY_<PROVIDER>_KEY in the environment or .env."""
    env = read_env_file(root / ".env")
    names = {p: f"GATEWAY_{p.upper()}_KEY" for p in GATEWAY_PROVIDERS}
    return {p: v for p, n in names.items() if (v := os.environ.get(n) or env.get(n))}


def gateway_openai_url(root):
    """GATEWAY_OPENAI_BASE_URL without its /v1 (Bifrost adds that itself), or None for api.openai.com."""
    # ponytail: 'openai' is either OpenAI or one OpenAI-style gateway, not both; use Bifrost custom providers if you need both
    url = os.environ.get("GATEWAY_OPENAI_BASE_URL") or read_env_file(root / ".env").get("GATEWAY_OPENAI_BASE_URL")
    if not url:
        return None
    if not re.fullmatch(r"https?://[^@?#\s/]+(/[^@?#\s]*)?", url):  # same rule as ai.base_url: no credential can hide in it
        raise Refused("GATEWAY_OPENAI_BASE_URL in .env must look like https://host/v1 (no user:password@, no ?query)")
    return url.rstrip("/").removesuffix("/v1")


def gateway_config(providers, openai_url=None):
    """Bifrost's config.json: admin login on, virtual keys mandatory, one key per provider read from the container's environment."""
    config = {"client": {"enforce_auth_on_inference": True,
                         "disable_content_logging": True, "log_retention_days": 30},  # usage rows only: never what people typed or were told
            "governance": {"auth_config": {"is_enabled": True, "admin_username": "admin", "admin_password": "env.GATEWAY_ADMIN_PASSWORD",
                                           "disable_auth_on_inference": False}},
            "providers": {p: {"keys": [{"name": f"{p}-key", "value": f"env.GATEWAY_{p.upper()}_KEY", "models": ["*"], "weight": 1.0}],
                              "network_config": {"stream_idle_timeout_in_seconds": GATEWAY_IDLE,
                                                 "max_retries": GATEWAY_RETRIES, "retry_backoff_initial": 500, "retry_backoff_max": 4000}}  # milliseconds
                          for p in providers},
            "config_store": {"enabled": True, "type": "sqlite", "config": {"path": "/app/data/config.db"}}}
    if openai_url and "openai" in config["providers"]:
        config["providers"]["openai"]["network_config"]["base_url"] = openai_url
    return config


class GatewayApi:
    def __init__(self, base, password):
        self.base, self.auth = base, "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # a PC proxy setting must not catch 127.0.0.1

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.base + path, method=method, headers={"Authorization": self.auth, "Content-Type": "application/json"},
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with self.opener.open(request, timeout=30) as answer:
                return json.loads(answer.read() or b"null")
        except urllib.error.HTTPError as error:
            try:  # only the gateway's own message: bodies of create/list answers hold the virtual key
                said = str(json.loads(error.read())["error"]["message"])[:150]
            except (ValueError, KeyError, TypeError):
                said = ""
            if error.code == 401:
                raise Refused("the gateway refused the admin login: GATEWAY_ADMIN_PASSWORD in .env is not the one the gateway was started with") from None
            raise Refused(f"the gateway answered {error.code} to {method} {path}: {said or 'no message'}") from None
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise Refused(f"the gateway is not reachable ({type(error).__name__})\n  {GATEWAY_NEXT}") from None


@contextlib.contextmanager
def gateway_tunnel():
    """The admin address of the gateway: an SSH tunnel to the docker host's 127.0.0.1:3290 for the length of the `with`."""
    host = docker_host() or ""
    if not host.startswith("ssh://"):  # a docker on this PC publishes the port here
        yield f"http://127.0.0.1:{GATEWAY_PORT}"
        return
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    ssh = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-N", "-L", f"{port}:127.0.0.1:{GATEWAY_PORT}",
                            host.removeprefix("ssh://")], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if ssh.poll() is not None:
                raise Refused(f"the SSH tunnel to the gateway did not open\n  {reach_hint()}")
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise Refused(f"the SSH tunnel to the gateway did not open in time\n  {reach_hint()}")
        yield f"http://127.0.0.1:{port}"
    finally:
        ssh.terminate()
        ssh.wait()


@contextlib.contextmanager
def gateway_api(root):
    try:
        password = need(root, "GATEWAY_ADMIN_PASSWORD")
    except Refused:
        raise Refused(f"GATEWAY_ADMIN_PASSWORD is not set in {root / '.env'}\n  {GATEWAY_NEXT} (it makes one)") from None
    with gateway_tunnel() as base:
        yield GatewayApi(base, password)


def require_gateway_net():
    args = ["network", "inspect", GATEWAY_NET]
    done = docker(args, check=False)
    if done.returncode and not any(m in done.stderr.decode(errors="replace").lower() for m in UNREACHABLE):
        raise Refused(f"the gateway is not set up on the docker host (no network {GATEWAY_NET})\n  {GATEWAY_NEXT}")
    finish(done, args, True)


def list_vks(api):
    return (api.call("GET", VK_PATH) or {}).get("virtual_keys") or []  # an empty list comes back as null


def vk_body(cfg):
    ai = cfg["ai"]
    provider, model = ai["model"].split("/", 1)  # the first slash only: OpenRouter model names have more
    return {"name": vk_name(cfg["id"]), "is_active": True, "budgets": [{"max_limit": float(ai["monthly_budget"]), "reset_duration": "1M"}],
            "provider_configs": [{"provider": provider, "weight": 1.0, "allowed_models": [model], "key_ids": ["*"]}]}


def vk_shape(vk):
    return ([(b["max_limit"], b["reset_duration"]) for b in vk.get("budgets") or []],
            [(c["provider"], c["allowed_models"]) for c in vk.get("provider_configs") or []])


def ensure_vk(api, cfg):
    """Create the client's virtual key, or update it if it differs (an unchanged one is left alone: spend stays); returns its value."""
    want = vk_body(cfg)
    provider = want["provider_configs"][0]["provider"]
    if provider not in [p["name"] for p in (api.call("GET", "/api/providers") or {}).get("providers") or []]:
        raise Refused(f"the gateway has no key for provider '{provider}': add GATEWAY_{provider.upper()}_KEY=<key> to .env,"
                      " then run `uv run factory.py gateway up`")
    found = next((v for v in list_vks(api) if v["name"] == want["name"]), None)
    if not (found and found.get("is_active") and vk_shape(found) == vk_shape(want)):
        done = api.call("PUT", f"{VK_PATH}/{found['id']}", want) if found else api.call("POST", VK_PATH, want)
        found = (done or {}).get("virtual_key")
    if not (found or {}).get("value"):
        raise Refused(f"the gateway gave no value for virtual key {want['name']}")
    return found["value"]


def spend_text(vk):
    """'used/limit' in US dollars from a virtual key as the gateway lists it."""
    budgets = (vk or {}).get("budgets") or []
    return f"${budgets[0].get('current_usage', 0):.2f}/${budgets[0]['max_limit']:g}" if budgets else "?"


def gateway_healthy(base):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/health", timeout=3) as answer:
            return answer.status == 200
    except (OSError, ValueError):
        return False


def gateway_up(root):
    with global_lock(root, "gateway up", wait=5):
        return _gateway_up(root)


def _gateway_up(root):
    name, env = "GATEWAY_ADMIN_PASSWORD", root / ".env"
    if not (os.environ.get(name) or read_env_file(env).get(name)):  # made once, kept in .env, never printed
        text = read_utf8(env, "utf-8-sig") if env.is_file() else ""
        # Bifrost wants 12+ characters with upper, lower, digit and a symbol; no quote or # (read_env_file strips quotes)
        write_atomic(env, text + ("" if not text or text.endswith("\n") else "\n") + f"{name}=Aa1!{secrets.token_hex(12)}\n")
        print(f"added {name} to {env}")
    password, keys = need(root, "GATEWAY_ADMIN_PASSWORD"), gateway_keys(root)
    config = gateway_config(keys, gateway_openai_url(root))
    if not keys:
        print("warning: no GATEWAY_<PROVIDER>_KEY in .env (providers: " + ", ".join(GATEWAY_PROVIDERS) + "): the gateway will refuse every"
              " model call until you add one and run `gateway up` again")
    # A fingerprint of everything the container is made from rides on it as a label: unchanged and answering means leave it running
    # (a recreate drops every client's model calls in flight). Hashes only: no key value is stored anywhere.
    fingerprint = hashlib.sha256(json.dumps([config, GATEWAY_IMAGE, hashlib.sha256(password.encode()).hexdigest(),
                                             {p: hashlib.sha256(v.encode()).hexdigest() for p, v in sorted(keys.items())}]).encode()).hexdigest()[:16]
    seen = docker(["inspect", "-f", '{{.State.Running}} {{index .Config.Labels "factory.gateway"}}', GATEWAY], check=False)
    if seen.returncode:
        why = "first start"
    elif seen.stdout.split() != [b"true", fingerprint.encode()]:
        why = "its configuration changed, or it is not running, or it predates this check"
    else:
        with gateway_tunnel() as base:
            if gateway_healthy(base):
                print("gateway already up with this configuration: left running (admin password, virtual keys and spend untouched)")
                return
        why = "it was running but not answering /health"
    print(f"gateway: recreating it ({why})")
    if docker(["network", "inspect", GATEWAY_NET], check=False).returncode:
        docker(["network", "create", GATEWAY_NET])
    docker(["volume", "create", GATEWAY_VOLUME])
    # config.json is rewritten on every `up`; Bifrost applies it at start and keeps its virtual keys in the volume's SQLite database
    docker(["run", "--rm", "-i", "-v", f"{GATEWAY_VOLUME}:/app/data", "--entrypoint", "sh", GATEWAY_IMAGE, "-c", "cat > /app/data/config.json"],
           input=json.dumps(config).encode())
    docker(["rm", "-f", GATEWAY], check=False)
    env = {"GATEWAY_ADMIN_PASSWORD": password} | {f"GATEWAY_{p.upper()}_KEY": v for p, v in keys.items()}
    docker(["run", "-d", "--name", GATEWAY, "--restart", "unless-stopped", "--network", GATEWAY_NET, "-v", f"{GATEWAY_VOLUME}:/app/data",
            "-p", f"127.0.0.1:{GATEWAY_PORT}:8080", "--label", f"factory.gateway={fingerprint}", *[x for n in env for x in ("-e", n)], GATEWAY_IMAGE], env_extra=env)
    print("gateway started; waiting for it (about 20 s)...")
    with gateway_tunnel() as base:
        for _ in range(45):
            if gateway_healthy(base):
                break
            time.sleep(2)
        else:
            raise Refused(f"the gateway did not answer /health in 90 s\n  next: `docker logs {GATEWAY}` shows why")
    print(f"gateway up: provider keys {', '.join(sorted(keys)) or 'none'}; clients on the gateway connector can start")


def gateway_status(root):
    state = container_states(GATEWAY).get(GATEWAY)
    if state != "running":
        print(f"gateway: {'not created' if state is None else state}\n  {GATEWAY_NEXT}")
        return 1
    with gateway_api(root) as api:
        providers = sorted(p["name"] for p in (api.call("GET", "/api/providers") or {}).get("providers") or [])
        vks = sorted(v["name"] for v in list_vks(api))
    wanted = sorted(gateway_keys(root))
    print(f"gateway: running, admin login works\n  providers with a key: {', '.join(providers) or 'none'}\n  virtual keys: {', '.join(vks) or 'none'}")
    if set(wanted) - set(providers):
        print(f"  in .env but not in the gateway (run `gateway up`): {', '.join(sorted(set(wanted) - set(providers)))}")
    return 0


@locked("gateway key")
def gateway_key(root, client_id, delete):
    if delete:  # works after the client is gone
        with gateway_api(root) as api:
            found = next((v for v in list_vks(api) if v["name"] == vk_name(client_id)), None)
            if found:
                api.call("DELETE", f"{VK_PATH}/{found['id']}")
        print(f"deleted the virtual key {vk_name(client_id)}" if found else f"the gateway has no virtual key {vk_name(client_id)}")
        return
    cfg = load(root, client_id)
    if cfg["ai"]["connector"] != "gateway":
        raise Refused(f"client {client_id} does not use the gateway connector")
    with gateway_api(root) as api:
        ensure_vk(api, cfg)
    print(f"virtual key {vk_name(client_id)}: ${cfg['ai']['monthly_budget']:g} per month, model {cfg['ai']['model']}; applied to the gateway")
    print(f"  the gate gets the key at the next start: uv run factory.py restart {client_id}")


def save_client(root, client_id, cfg):
    """Check cfg exactly as load() would (on a temp copy), then replace clients/<id>/client.yml in one step. Raises Refused; the old file stays."""
    text = yaml.safe_dump(cfg, sort_keys=False)
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp)
        (copy / "clients" / client_id).mkdir(parents=True)
        (copy / "clients" / client_id / "client.yml").write_text(text, encoding="utf-8", newline="\n")
        for skill in cfg.get("skills") or []:
            if isinstance(skill, str) and (root / "skills" / skill / "SKILL.md").is_file():
                (copy / "skills" / skill).mkdir(parents=True)
                (copy / "skills" / skill / "SKILL.md").write_text("x", encoding="utf-8")
        load(copy, client_id)
    write_atomic(root / "clients" / client_id / "client.yml", text)


def edit_client(root, client_id, edit, command="settings", wait=0):
    """A settings write under the company lock: load, edit(cfg) changes it and returns a list of problems, save if there are none.
    Returns the problems ([] = saved). Refused when the company is busy, or when the result would not load."""
    with company_lock(root, client_id, command, wait):
        cfg = load(root, client_id)
        problems = edit(cfg)
        if not problems:
            save_client(root, client_id, cfg)
        return problems


@locked("migrate")
def migrate_to_gateway(root, client_id, model, budget):
    """Move a company from its own model key to the shared gateway. Returns the old key_ref name (to revoke), or None.
    Everything is checked before client.yml is touched; then client.yml, generate, restart."""
    cfg = load(root, client_id)
    ai = cfg["ai"]
    if ai["connector"] == "gateway":
        raise Refused(f"{client_id} is already on the gateway; nothing changed")
    if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not math.isfinite(budget) or budget <= 0:
        raise Refused("--budget is required: a number above 0 (US dollars per month); nothing changed")
    if not isinstance(model, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*/\S+", model):
        raise Refused("--model is <provider>/<model>, e.g. anthropic/claude-sonnet-4-5; nothing changed")
    require_gateway_net()
    if container_states(GATEWAY).get(GATEWAY) != "running":
        raise Refused(f"the gateway is not running; nothing changed\n  {GATEWAY_NEXT}")
    with gateway_api(root) as api:
        if model.split("/", 1)[0] not in [p["name"] for p in (api.call("GET", "/api/providers") or {}).get("providers") or []]:
            raise Refused(f"the gateway has no key for provider '{model.split('/', 1)[0]}': add GATEWAY_{model.split('/', 1)[0].upper()}_KEY=<key>"
                          " to .env, then run `uv run factory.py gateway up`; nothing changed")
    path = root / "clients" / client_id / "client.yml"
    old_key, old_bytes = ai.get("key_ref"), path.read_bytes()
    ai.pop("key_ref", None)
    ai.pop("base_url", None)
    ai.update(connector="gateway", model=model, monthly_budget=float(budget))
    save_client(root, client_id, cfg)
    try:
        generate(root, client_id)
    except BaseException:
        path.with_name(".tmp-old").write_bytes(old_bytes)  # generate has no docker step: put the old file back, byte for byte
        os.replace(path.with_name(".tmp-old"), path)
        raise
    print(f"{client_id}: client.yml now uses the gateway ({model}, ${float(budget):g} per month)")
    print(f"  revoke the old model key held in {old_key or '<key_ref>'} where you issued it, and delete that line from .env"
          f" (when no other client uses it)")
    try:
        restart(root, client_id)
    except Refused as error:
        raise Refused(f"{error}\n  client.yml and the generated files are on the gateway already; fix the cause, then run: uv run factory.py restart"
                      f" {client_id}") from None
    return old_key


# ---------- list, logs, allow, check, doctor ----------
# ---------- tunnel ----------
# One cloudflared container (fac-tunnel) carries every company's public address to its gate, over a network only the tunnel and the gates share:
# nothing is published on a port. Cloudflare's own DNS record for each address is added once and never overwritten or deleted by us.
TUNNEL, TUNNEL_NET, TUNNEL_SETUP = "fac-tunnel", "fac-tunnel-net", "fac-tunnel-setup"
TUNNEL_IMAGE = "cloudflare/cloudflared@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4"  # 2026.12.2
TUNNEL_TAG = "cloudflare/cloudflared:2026.12.2"  # the same version by name, for the one command the owner types
NOT_PUBLIC = (".localhost", ".ts.net", ".example", ".test")  # names that only exist on a private network or nowhere
UUID = r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"


def tunnel_dir(root):
    return root / "data" / "cloudflare"


def tunnel_login(root):
    where = str(tunnel_dir(root))
    return f'docker run --rm -v {f"{chr(34)}{where}{chr(34)}" if " " in where else where}:/home/nonroot/.cloudflared {TUNNEL_TAG} tunnel login'


def cert_ok(root):
    try:
        return "ARGO TUNNEL TOKEN" in (tunnel_dir(root) / "cert.pem").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def saved_tunnel(root):
    """(tunnel id, {hostname: service}) from the config the last `tunnel up` wrote; (None, {}) when there is none."""
    try:
        cfg = yaml.safe_load(read_utf8(tunnel_dir(root) / "config.yml"))
    except (OSError, yaml.YAMLError, Refused):
        return None, {}
    rules = cfg.get("ingress") if isinstance(cfg, dict) else None
    return cfg.get("tunnel") if isinstance(cfg, dict) else None, {r["hostname"]: r.get("service") for r in rules or [] if isinstance(r, dict) and "hostname" in r}


def tunnel_private(cfg):
    """Why this company must never get a public address (a short reason for the owner), or None when it may."""
    host = cfg["hostname"].lower()
    if cfg["auth"]["provider"] == "dev":
        return "test login"
    if ":" in host:
        return "address with a port"
    if any(f".{host}".endswith(x) for x in NOT_PUBLIC):
        return "test address"
    return None


def tunnel_state(root):
    """{"cert", "created", "running", "hosts"}; a docker that cannot be reached is refused."""
    running = container_states(TUNNEL).get(TUNNEL) == "running"
    return {"cert": cert_ok(root), "created": (tunnel_dir(root) / "tunnel.json").is_file(), "running": running, "hosts": sorted(h.lower() for h in saved_tunnel(root)[1])}


def cloudflared(root, args, fetch=None):
    """Run one cloudflared command in a throwaway container that holds cert.pem only while it runs, and is always removed.
    (exit code, output lines, text of the file `fetch` inside the container, if asked for and the command succeeded)"""
    docker(["rm", "-fv", TUNNEL_SETUP], check=False)  # one left behind by a crash
    try:
        docker(["create", "--name", TUNNEL_SETUP, TUNNEL_IMAGE, "tunnel", "--origincert", "/tmp/cert.pem", *args])
        docker(["cp", str(tunnel_dir(root) / "cert.pem"), f"{TUNNEL_SETUP}:/tmp/cert.pem"])
        done = docker(["start", "-a", TUNNEL_SETUP], check=False)
        text = (done.stdout + b"\n" + done.stderr).decode(errors="replace")
        lines = [re.sub(r"[A-Za-z0-9+/_]{40,}", "...", line.strip()) for line in text.splitlines() if line.strip()]  # nothing key-like is repeated
        return done.returncode, lines, read_back(f"{TUNNEL_SETUP}:{fetch}") if fetch and not done.returncode else None
    finally:
        docker(["rm", "-fv", TUNNEL_SETUP], check=False)


def tunnel_up(root, counts=None):
    """0: every company that may be public is connected; 1: some could not be (the others are). counts, if given, gets "ok" and "bad"."""
    with global_lock(root, "tunnel up"):
        return _tunnel_up(root, {} if counts is None else counts)


def _tunnel_up(root, counts):
    where, creds = tunnel_dir(root), tunnel_dir(root) / "tunnel.json"
    if not cert_ok(root):
        raise Refused(f"{'cert.pem is not a Cloudflare certificate' if (where / 'cert.pem').exists() else 'Cloudflare has not been told to allow this PC yet'}."
                      f" Run this once, sign in in the browser window it shows and pick your domain; it saves data/cloudflare/cert.pem:\n"
                      f"  {tunnel_login(root)}\n  next: then run `uv run factory.py tunnel up` again")
    if not creds.is_file():
        name = f"factory-{secrets.token_hex(3)}"
        code, lines, got = cloudflared(root, ["create", "--credentials-file", "/tmp/tunnel.json", name], "/tmp/tunnel.json")
        if code:
            raise Refused(f"cloudflared could not create the tunnel: {(lines[-1] if lines else 'no message')[:200]}")
        try:
            assert re.fullmatch(UUID, json.loads(got)["TunnelID"])
        except (AssertionError, TypeError, ValueError, KeyError):
            raise Refused(f"the tunnel {name} was made, but its credentials could not be read back; delete it in Cloudflare (Zero Trust -> Networks -> Tunnels),"
                          " then run `tunnel up` again") from None
        write_atomic(creds, got)
        print(f"created the tunnel {name}")
    try:
        tid = json.loads(read_utf8(creds))["TunnelID"]
        assert re.fullmatch(UUID, tid)
    except (AssertionError, TypeError, ValueError, KeyError):
        raise Refused("data/cloudflare/tunnel.json is not a Cloudflare tunnel's credentials; move it away and run `tunnel up` again (a new tunnel is made)") from None
    before_id, before = saved_tunnel(root)
    before = before if before_id == tid else {}  # a config of another tunnel proves nothing
    connected, bad, zone = {}, 0, None  # hostname -> company id; zone: the domain the certificate allows, once an answer has shown it
    unread = set()  # companies whose client.yml does not load
    for client_id in sorted(p.parent.name for p in root.glob("clients/*/client.yml")):
        try:
            cfg = load(root, client_id)
        except Refused as error:
            why = f"its client.yml does not load: {str(error).splitlines()[0][:150]}"
            unread.add(client_id)
            kept = next((h for h, service in before.items() if service == f"http://fac-{client_id}-gate:8080" and h not in connected), None)
            if kept:  # a typing mistake must not take a live company offline
                connected[kept] = client_id
                bad += 1
            print(f"  {client_id}  {f'{kept}  kept as it was' if kept else 'skipped'}, {why}")
            continue
        host, provider = cfg["hostname"], cfg["auth"]["provider"]
        why = ("test login (dev): never made public" if provider == "dev" else "the address has a port" if ":" in host
               else "a private or test name" if any(f".{host}".endswith(x) for x in NOT_PUBLIC) else "")
        if why:
            print(f"  {client_id}  {host}  not public: {why}")
            continue
        if host in connected:
            bad += 1
            print(f"  {client_id}  {host}  NOT connected: {connected[host]} already uses this address")
        elif before.get(host) == f"http://fac-{client_id}-gate:8080":
            connected[host] = client_id
            print(f"  {client_id}  {host}  already connected")
        elif zone and host != zone and not host.endswith(f".{zone}"):  # an earlier answer showed this is outside the allowed domain: no more stray records
            bad += 1
            print(f"  {client_id}  {host}  NOT connected: not under the domain that was allowed ({zone}); nothing was asked of Cloudflare")
        else:
            try:
                code, lines, _ = cloudflared(root, ["route", "dns", tid, host])
            except Refused as error:
                code, lines = 1, [str(error).splitlines()[0]]
            text = " ".join(lines)
            if code == 0 and tid in text and re.search(rf"(?<![\w.-]){re.escape(host)}(?![\w.-])", text, re.IGNORECASE):  # names this tunnel and exactly this host
                connected[host] = client_id
                print(f"  {client_id}  {host}  connected")
                continue
            bad += 1
            added = re.search(r"CNAME (\S+)", text)
            if code == 0 and tid in text and added and added.group(1).lower().startswith(f"{host}."):  # cloudflared appended the allowed domain
                zone = added.group(1).lower()[len(host) + 1:]
                print(f"  {client_id}  {host}  NOT connected: this address is not under the domain that was allowed ({zone}). Cloudflare added the unused"
                      f" record {added.group(1)}: delete it in Cloudflare (DNS)")
            else:
                print(f"  {client_id}  {host}  NOT connected: {(lines[-1] if lines else 'no answer')[:200]}")
    rules = [{"hostname": host, "service": f"http://fac-{client_id}-gate:8080"} for host, client_id in sorted(connected.items())]
    config = yaml.safe_dump({"tunnel": tid, "credentials-file": "/etc/cloudflared/tunnel.json", "ingress": [*rules, {"service": "http_status:404"}]}, sort_keys=False)
    write_atomic(where / "config.yml", config)
    if docker(["network", "inspect", TUNNEL_NET], check=False).returncode:
        docker(["network", "create", TUNNEL_NET])
    for host, client_id in sorted(connected.items()):
        if client_id in unread:  # it may have the test login by now: nothing new is opened for it
            continue
        done = docker(["network", "connect", TUNNEL_NET, f"fac-{client_id}-gate"], check=False)
        err = done.stderr.decode(errors="replace").strip().lower()
        if done.returncode and "already exists" not in err:
            if "no such container" in err:
                print(f"  {client_id}: its gate is not running; `uv run factory.py start {client_id}` connects it")
            else:
                bad += 1
                print(f"  {client_id}: its gate could not join {TUNNEL_NET}: {err[-150:]}")
    fingerprint = hashlib.sha256(json.dumps([config, hashlib.sha256(creds.read_bytes()).hexdigest(), TUNNEL_IMAGE]).encode()).hexdigest()[:16]
    seen = docker(["inspect", "-f", '{{.State.Running}} {{index .Config.Labels "factory.tunnel"}}', TUNNEL], check=False)
    if not seen.returncode and seen.stdout.split() == [b"true", fingerprint.encode()]:
        print("tunnel already running with this configuration: left alone")
    else:
        docker(["rm", "-fv", TUNNEL], check=False)
        docker(["create", "--name", TUNNEL, "--restart", "unless-stopped", "--network", TUNNEL_NET, "--label", f"factory.tunnel={fingerprint}",
                "--log-opt", "max-size=10m", "--log-opt", "max-file=3", TUNNEL_IMAGE, "tunnel", "--no-autoupdate", "--config", "/etc/cloudflared/config.yml", "run"])
        with tempfile.TemporaryDirectory(dir=where) as stage:  # a folder, so docker makes /etc/cloudflared whatever the image holds
            os.chmod(stage, 0o755)
            (Path(stage) / "config.yml").write_bytes(config.encode())
            (Path(stage) / "tunnel.json").write_bytes(creds.read_bytes())
            docker(["cp", f"{stage}{os.sep}.", f"{TUNNEL}:/etc/cloudflared"])
        docker(["start", TUNNEL])
        print(f"tunnel started with {len(connected)} address(es)")
    counts.update(ok=len(connected), bad=bad)
    return 1 if bad else 0


def tunnel_status(root):
    state = tunnel_state(root)
    print("permission for your domain: " + ("given" if state["cert"] else f"not given yet; run this once: {tunnel_login(root)}"))
    print("tunnel: " + ("made" if state["created"] else "not created yet (`uv run factory.py tunnel up` makes it)"))
    print("container: " + ("running" if state["running"] else "not running"))
    print("connected addresses: " + (", ".join(state["hosts"]) or "none"))
    if state["hosts"] and not state["running"]:
        print("  next: uv run factory.py tunnel up")
        return 1
    return 0


def list_clients(root):
    ids = sorted(p.parent.name for p in root.glob("clients/*/client.yml"))
    if not ids:
        print("no clients yet. Create one with: uv run factory.py new-client <id> --app librechat --preset general-assistant --name '<company>'"
              " --hostname <host> --auth cloudflare-access|clerk --allow-email <email>   (details: SETUP.md section F)")
        return 0
    states = container_states("fac-")  # one call for all clients; an unreachable docker is refused here, not shown as "stopped"

    def one(client_id):
        try:
            state, port = status(root, client_id, states)
            cfg = load(root, client_id)
            return state, port, f"https://{cfg['hostname']}", cfg["auth"]["provider"], cfg["ai"]
        except Refused as error:
            return f"invalid client.yml: {str(error).splitlines()[0]}", None, "-", "-", {}

    # ponytail: 4 workers at most; each probe is its own SSH session and sshd MaxStartups limits concurrent ones.
    with ThreadPoolExecutor(max_workers=4) as pool:
        found = list(pool.map(one, ids))
    rows, details, healthy = [("id", "state", "port", "url", "auth")], [], True
    spend = None  # {virtual key name: key} when some client is on the gateway: one call for all of them
    if any(found_ai.get("connector") == "gateway" for *_, found_ai in found):
        rows[0] += ("spend/budget",)
        try:
            with gateway_api(root) as api:
                spend = {v["name"]: v for v in list_vks(api)}
        except Refused as error:
            spend = {}
            details.append(f"spend: {str(error).splitlines()[0]}")
    for client_id, (state, port, url, provider, ai) in zip(ids, found):
        healthy &= not state.startswith(("unhealthy", "starting", "invalid"))
        if ":" in state:  # keep the table aligned: the reason goes below it
            details.append(f"{client_id}: {state}")
            state = state.split(":")[0]
        rows.append((client_id, state, str(port or "-"), url, provider) + (
            (spend_text(spend.get(vk_name(client_id))) if ai.get("connector") == "gateway" else "-",) if spend is not None else ()))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    if details:
        print("\n".join(details))
    return 0 if healthy else 1


def health_report(root, now=None):
    """[{id, state, port, spend, budget, percent, backup_days, lockdown, problems}] for every company: one docker ps, one gateway call."""
    now = now or datetime.now(timezone.utc)
    ids = sorted(p.parent.name for p in root.glob("clients/*/client.yml"))
    if not ids:
        return []
    states = container_states("fac-")  # docker unreachable: Refused, not a list of "stopped"
    newest = {}
    for _, cid, _, created in list_backups(root):
        newest.setdefault(cid, created)  # newest first

    def one(client_id):
        row = {"id": client_id, "state": "invalid", "port": None, "spend": None, "budget": None, "percent": None, "backup_days": None,
               "lockdown": None, "problems": [], "_gateway": False}
        try:
            cfg = load(root, client_id)
        except Refused as error:
            row["problems"].append(f"invalid client.yml: {str(error).splitlines()[0]}")
            return row
        try:
            text, row["port"] = status(root, client_id, states)
        except Refused as error:  # docker or the probe failed: the file is fine, the state is not known
            text = "unknown"
            row["problems"].append(f"status unknown: {str(error).splitlines()[0] if str(error) else type(error).__name__}")
        row["state"], row["lockdown"], row["_gateway"] = text.split(":")[0], locked_down(cfg), cfg["ai"]["connector"] == "gateway"
        if row["_gateway"]:
            row["budget"] = float(cfg["ai"]["monthly_budget"])
        if row["state"] in ("unhealthy", "starting"):
            row["problems"].append(text)
        if not row["lockdown"]:
            row["problems"].append("lock-down off")
        if client_id in newest:
            row["backup_days"] = (now - newest[client_id]).days
        if row["backup_days"] is None:
            row["problems"].append("no backup for 7+ days (never backed up)")
        elif now - newest[client_id] >= timedelta(days=7):
            row["problems"].append(f"no backup for {row['backup_days']} days")
        return row

    with ThreadPoolExecutor(max_workers=4) as pool:  # as in list_clients
        rows = list(pool.map(one, ids))
    if any(r["_gateway"] for r in rows):
        try:
            with gateway_api(root) as api:
                vks = {v["name"]: v for v in list_vks(api)}
        except Refused:
            vks = None
        for row in (r for r in rows if r["_gateway"]):
            if vks is None:
                row["problems"].append("gateway unreachable")
                continue
            budgets = (vks.get(vk_name(row["id"])) or {}).get("budgets") or []
            if budgets:
                row["spend"] = float(budgets[0].get("current_usage", 0))
                row["percent"] = round(row["spend"] / row["budget"] * 100, 1)
                if row["spend"] >= row["budget"]:
                    row["problems"].append("budget spent")
                elif row["spend"] >= row["budget"] * 0.9:
                    row["problems"].append("budget 90% used")
    for row in rows:
        del row["_gateway"]
    return rows


def show_health(root, as_json):
    rows = health_report(root)
    if as_json:
        print(json.dumps(rows, indent=1))
    elif not rows:
        print("no clients yet")
    else:
        table = [("id", "state", "spend/budget", "used", "backup", "lock-down")] + [
            (r["id"], r["state"], f"${r['spend']:.2f}/${r['budget']:g}" if r["spend"] is not None else "-",
             f"{r['percent']:g}%" if r["percent"] is not None else "-", f"{r['backup_days']}d" if r["backup_days"] is not None else "never",
             {True: "on", False: "off", None: "-"}[r["lockdown"]]) for r in rows]
        widths = [max(len(t[i]) for t in table) for i in range(6)]
        for t in table:
            print("  ".join(c.ljust(w) for c, w in zip(t, widths)).rstrip())
        for r in rows:
            for problem in r["problems"]:
                print(f"PROBLEM {r['id']}: {problem}")
    return 1 if any(r["problems"] for r in rows) else 0


def logs(root, client_id, tail, roles):
    load(root, client_id)
    if tail < 1:
        raise Refused("--tail must be a whole number, 1 or more")
    for role in roles:
        name = f"fac-{client_id}-{role}"
        args = ["logs", "--tail", str(tail), name]
        done = docker(args, check=False)
        if done.returncode and "no such container" in done.stderr.decode(errors="replace").lower():
            raise Refused(f"{name} does not exist yet: run `uv run factory.py start {client_id}`")
        finish(done, args, True)
        if len(roles) > 1:
            print(f"===== {name} =====")
        # ponytail: printed as is (Hermes may log what it likes); undecodable characters are replaced for old Windows consoles.
        encoding = sys.stdout.encoding or "utf-8"
        print((done.stdout + done.stderr).decode(errors="replace").rstrip().encode(encoding, "replace").decode(encoding))


def vendor_reminder(provider, action, value):
    """The step the operator still has to do at the login vendor, or ''."""
    if provider == "clerk":
        return (f"Also {action} {value} in the Clerk dashboard allowlist (Configure -> Restrictions) if you restricted"
                " sign-ups (SETUP.md D.5)")
    if provider == "cloudflare-access":
        return f"Also {action} {value} in the Access application's policy (Zero Trust -> Access -> Applications)"
    return ""


@locked("allow")
def allow(root, client_id, action, values, file=None, invite=False, skip_bad=False):
    """Change the allow-list and push it into the running gate without a restart. Returns the exit code.
    file: a CSV or pasted list of emails to add (already-allowed ones are skipped; a bad line refuses everything unless skip_bad).
    invite: also send each email (arguments and file) a Clerk invitation; Clerk clients only."""
    cfg = load(root, client_id)
    if (file or invite) and action != "add":
        raise Refused("--file and --invite go with `add` only; nothing changed")
    auth = cfg["auth"]
    secret = None
    if invite:  # every check before anything is written
        if auth["provider"] != "clerk":
            raise Refused("--invite is for clients that sign in with Clerk (it sends Clerk invitations); nothing changed")
        secret = need(root, auth["clerk"]["secret_key_ref"])
        if not secret.startswith("sk_test_"):
            raise Refused(f"{auth['clerk']['secret_key_ref']} must hold a Clerk development key (sk_test_...); nothing changed")
    values = list(dict.fromkeys(v.strip().lower() for v in values))
    entries = {key: list(auth.get(key, [])) for key in ("allowed_emails", "allowed_domains")}
    from_file, skipped = [], []
    if file:
        if not Path(file).is_file():
            raise Refused(f"no such file: {file}; nothing changed")
        from_file, problems = invites.parse_people(read_utf8(file))
        if problems and not skip_bad:
            raise Refused("\n".join([*problems[:20], *([f"... and {len(problems) - 20} more"] if len(problems) > 20 else []),
                                     f"{len(problems)} problem line(s) in {Path(file).name}; nothing changed (fix them, or --skip-bad leaves them out)"]))
        for problem in problems:
            print(f"skipped, {problem}")
        if not from_file and not values:
            raise Refused(f"no email addresses found in {Path(file).name}; nothing changed")
        skipped = [e for e in from_file if e in entries["allowed_emails"] or e in values]
        values += [e for e in from_file if e not in skipped]
    for value in values:
        key, kind = ("allowed_emails", "email") if "@" in value else ("allowed_domains", "domain")
        if not re.search(AUTH["properties"][key]["items"]["pattern"], value):
            raise Refused(f"'{value[:80]}' is not a valid {kind} (an argument with @ is an email like owner@example.com;"
                          " otherwise a domain like example.com; no * or /); nothing changed")
        if action == "add":
            if value in entries[key]:
                raise Refused(f"{value} is already in {key}; nothing changed")
            entries[key].append(value)
        else:
            if value not in entries[key]:
                raise Refused(f"{value} is not in {key}; nothing changed")
            entries[key].remove(value)
    if not any(entries.values()):
        raise Refused("this would remove every entry and lock everyone out. Add the new one first, then remove the old one; nothing changed")
    for email in (cfg.get("custom") or {}).get("people", {}):  # client.yml would no longer load with a person who is not allowed
        if email not in entries["allowed_emails"] and email.rpartition("@")[2] not in entries["allowed_domains"]:
            raise Refused(f"{email} has custom settings (custom.people in client.yml): delete those first, then remove them; nothing changed")
    for key, items in entries.items():
        if items:
            auth[key] = items
        else:
            auth.pop(key, None)  # the schema wants at least one entry per key present
    # ponytail: re-dumped, so comments in client.yml are lost (the file new-client writes has none).
    if values:
        write_atomic(root / "clients" / client_id / "client.yml", yaml.safe_dump(cfg, sort_keys=False))
    allowed = [*auth.get("allowed_emails", []), *auth.get("allowed_domains", [])]
    many = lambda items, n: ", ".join(items) if len(items) <= n else f"{len(items)} entries"  # noqa: E731
    if values:
        print(f"{client_id}: {'added' if action == 'add' else 'removed'} {many(values, 5)}; now allowed: {many(allowed, 10)}")
    if skipped:
        print(f"{len(skipped)} address(es) already allowed, left as they were")
    code = 0
    try:
        state = gate_state(client_id)  # no generate: the allow-lists are not in the generated files, so hand edits there must not block this
        if not values:
            pass
        elif state == "live":
            push_allow(root, cfg, f"fac-{client_id}-gate")
            print("The running gate has the new list now (it re-reads it by itself). Nobody was signed out.")
        elif state == "stopped":
            print(f"{client_id} is not running, so there was nothing to update. Run `uv run factory.py start {client_id}` to start it with this list.")
        else:
            code = 1
            print(f"NOT APPLIED YET: the running gate was started before live allow-lists existed. Run `uv run factory.py restart {client_id}`"
                  " once (it signs everyone out); after that, `allow` changes apply without a restart.")
    except Refused as error:
        raise Refused(f"{error}\n  The change is saved in client.yml but NOT applied to the live gate. Once docker is reachable,"
                      f" apply it with: uv run factory.py restart {client_id}   (it signs everyone out)") from None
    emails = [v for v in dict.fromkeys([*values, *skipped]) if "@" in v] if invite else []
    if invite and not emails:
        print("--invite: no email addresses to invite (domains cannot be invited)")
    elif emails:
        try:
            outcomes = invites.invite(secret, emails, f"https://{cfg['hostname']}/__gate/sign-in")
        except ValueError as error:
            raise Refused(f"invitations not sent: {error}") from None
        print(f"Clerk invitations ({len(outcomes)}):")
        for email, outcome in outcomes:
            print(f"  {email}: {outcome}")
        code = code or int(any(outcome.startswith("failed") for _, outcome in outcomes))
    for value in values:
        if value not in emails and (note := vendor_reminder(auth["provider"], action, value)):
            print(note)
    return code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a 302 then arrives as an HTTPError we can read


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url):
    """(status, first bytes of the body), or (kind, b"") with kind dns|tls|refused|timeout|other when no HTTP answer came."""
    request = urllib.request.Request(url, headers={"User-Agent": "factory-check"})  # ponytail: Cloudflare bot rules may still challenge it
    try:
        with OPENER.open(request, timeout=10) as reply:
            return reply.status, reply.read(200)
    except urllib.error.HTTPError as error:
        try:
            return error.code, error.read(2000)  # the gate's own refusal pages say why
        except Exception:
            return error.code, b""
    except OSError as error:  # URLError is an OSError
        reason = getattr(error, "reason", error)
        kinds = ((socket.gaierror, "dns"), (ssl.SSLError, "tls"), (ConnectionRefusedError, "refused"), (TimeoutError, "timeout"))
        return next((kind for cls, kind in kinds if isinstance(reason, cls)), "other"), b""


def trouble(got, host, port):
    """One line saying what went wrong with a request and what to do."""
    hints = {"dns": f"DNS: {host} does not resolve; the tunnel route or hostname is missing (SETUP.md section C step 3)",
             "tls": "TLS: certificate or handshake failed; Cloudflare is probably not in front of this hostname (check the tunnel route and that the DNS record is proxied)",
             "refused": f"connection refused by {host}; check cloudflared is running on the docker host",
             "timeout": f"no answer from {host} within 10 s; check cloudflared is running on the docker host",
             "other": f"could not reach {host}; check your internet connection and the hostname"}
    if got in hints:
        return hints[got]
    if got in (404, 502):
        return f"HTTP {got}: the tunnel route points at the wrong port; it must be http://127.0.0.1:{port or '<port: run start first>'}"
    return f"unexpected HTTP {got}"


def bad_host(got, body):
    """True when the gate answered 403 because the tunnel sent a Host it does not serve."""
    return got == 403 and (b"bad_host" in body or b"This address isn" in body)


def check(root, client_id):
    cfg = load(root, client_id)
    host, port = cfg["hostname"], saved_port(root, client_id)
    failed = False

    def say(ok, text):
        nonlocal failed
        failed |= not ok
        print(f"{'OK  ' if ok else 'FAIL'} {text}")

    wrong_host = f"the tunnel sends the wrong Host: set HTTP Host Header to {host} in the tunnel route (SETUP.md C.3)"
    got, body = fetch(f"https://{host}/__gate/health")
    if bad_host(got, body):
        say(False, f"gate health: {wrong_host}")
        print("skip login check: fix the Host header first, then run check again")
        return 1
    if got == 200 and body.strip() == b"ok":
        say(True, "gate health: 200 ok")
    elif got in (302, 401, 403) and cfg["auth"]["provider"] == "cloudflare-access":
        # ponytail: Cloudflare Access answers before our gate, so its health page is out of reach; `status` covers the gate itself.
        say(True, f"gate health: {got} from Cloudflare Access (it answers before the gate; use `status` to see the gate itself)")
    else:
        say(False, "gate health: " + ("200 but not the gate's 'ok'; something else answers on this hostname" if got == 200
                                      else trouble(got, host, port)))
    if isinstance(got, str):
        print("skip login check: the address could not be reached")
        return 1
    got, body = fetch(f"https://{host}/")
    if bad_host(got, body):
        say(False, f"stranger without a login: {wrong_host}")
    elif got in (401, 403, 302):
        say(True, f"stranger without a login: refused ({got})")
    elif got == 200:
        say(False, f"stranger without a login: got 200; the gate is open or bypassed. Run `uv run factory.py stop {client_id}` until it is fixed")
    else:
        say(False, "stranger without a login: " + trouble(got, host, port))
    return 1 if failed else 0


def doctor(root):
    failed = warnings = 0

    def line(ok, label, fix=""):
        nonlocal failed
        failed += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {label}" + ("" if ok else f": {fix}"))

    env = root / ".env"
    try:
        read_env_file(env)
        line(True, ".env is readable" if env.is_file() else ".env not found (fine if every variable is set in the shell)")
    except NotUtf8:
        line(False, ".env is readable as UTF-8", "re-save it as UTF-8 (Notepad: Save As, Encoding UTF-8; `>` in Windows PowerShell 5.1 writes UTF-16), then run doctor again")
        return 1  # every later check reads .env

    def present(name, label, fix):
        try:
            need(root, name)
            line(True, label)
        except Refused:
            line(False, label, fix)

    present("FACTORY_DOCKER_HOST", "FACTORY_DOCKER_HOST is set", f"add FACTORY_DOCKER_HOST=ssh://<host> to {env} (SETUP.md section A), or"
            " FACTORY_DOCKER_HOST=local to use Docker Desktop on this PC (section P)")
    try:
        reachable = docker(["version", "--format", "{{.Server.Version}}"], check=False).returncode == 0
        fix = reach_hint()
    except Refused as error:
        reachable, fix = False, str(error)
    line(reachable, "docker is reachable", fix)
    try:
        gate_tag(root)
        line(True, "gate/ is present")
    except Refused:
        line(False, "gate/ is present", "the gate/ folder is missing or empty; restore it from the factory's own copy")
    ids = sorted(p.parent.name for p in root.glob("clients/*/client.yml"))
    for client_id in ids:
        try:
            cfg = load(root, client_id)
        except Refused as error:
            lines = str(error).splitlines()
            line(False, f"client {client_id}: client.yml is valid", f"{lines[0]}{f' (+{len(lines) - 1} more)' if len(lines) > 1 else ''};"
                 f" fix it, then run `uv run factory.py generate {client_id} --dry-run`")
            continue
        line(True, f"client {client_id}: client.yml is valid")
        if "contact" not in cfg["settings"]:
            warnings += 1
            print(f"WARN client {client_id}: no settings.contact, so a refused visitor is not told whom to ask. Add `contact: help@youragency.com`"
                  f" under settings in clients/{client_id}/client.yml, then run `uv run factory.py generate {client_id}` and `restart {client_id}`")
        for name in sorted(refs(cfg)):
            present(name, f"client {client_id}: {name} is in .env or the environment", f"add {name}=<value> to {env}")
        try:
            check_refs(root, cfg)
            line(True, f"client {client_id}: no key name shared with another client")
        except Refused as error:
            line(False, f"client {client_id}: no key name shared with another client", f"{error}; rename it in client.yml and .env")
        except yaml.YAMLError:
            pass  # the other client's own line reports its broken file
    note = f" ({warnings} warning(s) above: not failures)" if warnings else ""
    print(f"all checks passed{note}" if not failed else f"{failed} check(s) failed: fix the first FAIL line, then run doctor again")
    return 1 if failed else 0


# ---------- CLI ----------
def new_client(root, a):
    if not re.fullmatch(CLIENT_ID, a.id):
        raise Refused(f"client id must match {CLIENT_ID}")
    with company_lock(root, a.id, "new-client"):
        return _new_client(root, a)


def _new_client(root, a):
    preset = load_preset(root, a.preset) if getattr(a, "preset", None) else {}  # first: a bad preset writes nothing
    connector, model = a.connector or preset.get("connector"), a.model or preset.get("model")
    budget = a.monthly_budget if a.monthly_budget is not None else preset.get("monthly_budget")  # a flag beats the preset
    if budget is not None and not math.isfinite(budget):
        raise Refused("--monthly-budget must be a finite number (not inf or nan)")
    for flag, value in (("--connector", connector), ("--model", model)):
        if not value:
            raise Refused(f"{flag} is required (or a --preset that sets it)")
    name = (a.name or "").strip()
    if not name:
        raise Refused('--name is required: the company name the client\'s staff will see, e.g. --name "Acme Ltd"')
    contact = (a.contact or "").strip()
    if not contact:
        print("warning: no --contact. A visitor who is refused will not be told whom to ask. Add one with"
              " --contact help@youragency.com (or later: `contact:` under settings in client.yml, then generate and restart)")
    auth = {"provider": a.auth}
    if a.allow_email:
        auth["allowed_emails"] = a.allow_email
    if a.allow_domain:
        auth["allowed_domains"] = a.allow_domain
    if a.cf_team_domain or a.cf_aud:
        auth["cloudflare"] = {"team_domain": a.cf_team_domain, "aud": a.cf_aud}
    if a.clerk_publishable_key or a.clerk_secret_ref:
        auth["clerk"] = {"publishable_key": a.clerk_publishable_key, "secret_key_ref": a.clerk_secret_ref}
        if a.clerk_jwt_key_ref:
            auth["clerk"]["jwt_key_ref"] = a.clerk_jwt_key_ref
    ai = {"connector": connector, "model": model, **({"key_ref": a.key_ref} if a.key_ref else {}),
          **({"monthly_budget": budget} if budget is not None else {})}
    if a.base_url:
        ai["base_url"] = a.base_url
    chat = getattr(a, "app", None) == "librechat"
    if chat and a.no_lockdown:
        raise Refused("--no-lockdown is for Hermes only: LibreChat's admin pages always stay closed")
    locked = chat or not a.no_lockdown and preset.get("lockdown", True)
    version = {"librechat_version": list(librechat.IMAGES)[-1]} if chat else {"hermes_version": list(HERMES_IMAGES)[-1]}
    cfg = {"id": a.id, "name": name, **version, "hostname": a.hostname,
           "auth": auth, "ai": ai, "egress_allow": [], "skills": [], "settings": {"tone": preset.get("tone", "Plain, friendly and brief."),
                                                                       **({"contact": contact} if contact else {}), **({"lockdown": True} if locked else {}),
                                                                       **({"starters": preset["starters"]} if chat and "starters" in preset else {})}}
    if "features" in preset and not chat:  # LibreChat has no agent tools to switch off
        cfg["features"] = preset["features"]
    if "custom" in preset:
        cfg["custom"] = preset["custom"]
    text = yaml.safe_dump(cfg, sort_keys=False)
    folder, saved = root / "clients" / a.id, root / "clients" / a.id / "client.yml"
    marker = client_dir(root, a.id) / "creating"  # left by an attempt that did not reach the end of start; removed by a successful start
    if folder.exists() and saved.is_file():
        if read_utf8(saved) != text:  # a different company under this id: never touched
            raise Refused(f"client '{a.id}' already exists" + (" and its client.yml differs from these flags (an earlier new-client did not finish:"
                          " run it again with the same flags, or remove-client it first)" if marker.is_file() else ""))
        if not marker.is_file():  # a finished company (whatever its state): a re-run must not restart it and sign everyone out
            print(f"{a.id} already exists (state: {status(root, a.id)[0].split(':')[0]}); use start/restart")
            return
        print(f"{a.id}: client.yml is already there and identical to these flags; resuming: generate and start")
        check_refs(root, load(root, a.id))
        generate(root, a.id, force=True)  # the marker means the files under data/ are our own half-written output
    else:
        if folder.exists() and not (marker.is_file() and not any(folder.iterdir())):
            raise Refused(f"client '{a.id}' already exists")
        data_existed = client_dir(root, a.id).exists()
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("new-client did not finish; run it again with the same flags\n", encoding="utf-8")
        folder.mkdir(parents=True, exist_ok=True)
        try:  # anything that fails before start leaves no half-made client behind
            write_atomic(saved, text)
            check_refs(root, load(root, a.id))
            generate(root, a.id)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            if not data_existed:
                shutil.rmtree(client_dir(root, a.id), ignore_errors=True)
            marker.unlink(missing_ok=True)
            raise
    try:
        port = start(root, a.id)
    except Refused as error:
        raise Refused(f"{error}\n  client.yml is kept; fix the cause and run: uv run factory.py start {a.id}") from None
    print(f"{a.id} listening on the docker host at 127.0.0.1:{port}")
    print("\n".join(next_steps(load(root, a.id), port)))


def next_steps(cfg, port):
    """The by-hand steps after a successful new-client, filled in with this client's values."""
    host, name, provider = cfg["hostname"], cfg["name"], cfg["auth"]["provider"]
    steps = [f"Connect the public address: uv run factory.py tunnel up (SETUP.md C; it adds a DNS record for {host} and never changes one that exists)."
             f" Or by hand: in the Cloudflare tunnel add a route: {host} -> http://127.0.0.1:{port}, and under Additional application settings -> HTTP"
             f" set HTTP Host Header to {host} (SETUP.md C.3)."]
    if provider == "clerk":
        steps.append(f'In the Clerk dashboard name the application exactly "{name}", turn off social sign-in you do not want, and'
                     " restrict sign-ups to the people you allowed (SETUP.md D).")
    elif provider == "cloudflare-access":
        steps.append(f"Make sure the Access application for {host} allows the same people as this client's allow-list (SETUP.md C.2).")
    steps += [f"Test the public address: uv run factory.py check {cfg['id']}",
              f"Get the note for the client's staff: uv run factory.py welcome {cfg['id']}"]
    return [f"\nNext steps for {name}:", *[f"  {i}. {text}" for i, text in enumerate(steps, 1)]]


def welcome(root, client_id):
    """A paste-ready plain-text note for the client's staff."""
    cfg = load(root, client_id)
    host, provider = cfg["hostname"], cfg["auth"]["provider"]
    if provider == "dev":
        raise Refused("welcome is for clients that sign in with Cloudflare Access or Clerk; the dev login is for testing only")
    contact = cfg["settings"].get("contact") or "your account manager"
    if provider == "clerk":
        sign_in = "Sign in with the account you were invited with. The sign-in screen says \"Development mode\"; that is expected."
        sign_out = f"https://{host}/__gate/sign-out"
    else:
        sign_in, sign_out = "Follow the sign-in screen and use your work email address.", f"https://{host}/cdn-cgi/access/logout"
    shared = ("- You have your own private account, made the first time you open the page. Colleagues cannot see your chats."
              if app_of(cfg) == "librechat" else "- Everyone on your team shares one assistant. You can all see each other's chats, so do not put in anything\n"
              "  that colleagues should not read.")
    print(f"""Welcome to your team's AI assistant ({cfg['name']})

Open it here: https://{host}

Signing in: {sign_in}

Signing out: open {sign_out}

Good to know:
{shared}
- If you cannot get in, or something looks wrong, contact {contact}.""")


def main(argv=None, root=ROOT):
    parser = argparse.ArgumentParser(prog="factory")
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("new-client")
    new.add_argument("id")
    new.add_argument("--preset", help="start from presets/<name>.yml; flags you give win over it")
    for flag in ("hostname", "auth", "connector", "model", "key-ref", "base-url", "cf-team-domain", "cf-aud", "name", "contact",
                 "clerk-publishable-key", "clerk-secret-ref", "clerk-jwt-key-ref"):
        new.add_argument(f"--{flag}", required=flag in ("hostname", "auth"))  # connector/model: may come from a preset; key-ref: refused later unless gateway
    new.add_argument("--monthly-budget", type=float, help="US dollars per month; required for the gateway connector")
    new.add_argument("--app", choices=["hermes", "librechat"], default="hermes",
                     help="hermes: an agent with tools, one shared account (default); librechat: chat, a private account per person")
    new.add_argument("--no-lockdown", action="store_true", help="staff may open and change the agent's settings (default: they may not)")
    new.add_argument("--allow-email", action="append")
    new.add_argument("--allow-domain", action="append")
    make = commands.add_parser("generate")
    make.add_argument("id")
    make.add_argument("--dry-run", action="store_true", help="print the files, write nothing")
    make.add_argument("--force", action="store_true", help="overwrite files edited by hand under data/clients/<id>")
    for name in ("drift", "start", "stop", "restart"):
        commands.add_parser(name).add_argument("id")
    commands.add_parser("status").add_argument("id", nargs="?")
    commands.add_parser("list")
    commands.add_parser("doctor")
    commands.add_parser("check").add_argument("id")
    commands.add_parser("welcome").add_argument("id")
    show = commands.add_parser("logs")
    show.add_argument("id")
    show.add_argument("--tail", type=int, default=100)
    show.add_argument("--gate", action="store_true")
    show.add_argument("--app", "--hermes", dest="app_only", action="store_true")
    change = commands.add_parser("allow")
    change.add_argument("id")
    change.add_argument("action", choices=["add", "remove"])
    change.add_argument("values", nargs="*", metavar="value", help="emails (contain @) or domains")
    change.add_argument("--file", help="add: a CSV or pasted list of emails (a bad line refuses everything unless --skip-bad)")
    change.add_argument("--skip-bad", action="store_true", help="with --file: leave out bad lines instead of refusing")
    change.add_argument("--invite", action="store_true", help="add: also send each email a Clerk invitation (Clerk clients)")
    save = commands.add_parser("backup")
    save.add_argument("id", nargs="?")
    save.add_argument("--all", action="store_true", help="every company")
    save.add_argument("--keep", type=int, metavar="N", help="then delete this company's older backups beyond the newest N (1 or more)")
    commands.add_parser("backups").add_argument("id", nargs="?")
    commands.add_parser("health").add_argument("--json", action="store_true")
    commands.add_parser("presets")
    trail = commands.add_parser("audit")
    trail.add_argument("id", nargs="?")
    trail.add_argument("--tail", type=int, default=20)
    back = commands.add_parser("restore")
    back.add_argument("id")
    back.add_argument("file")
    back.add_argument("--confirm")
    back.add_argument("--from-other", metavar="ID", help="restore a backup that was made of another company (ID = the company in the file name)")
    gw = commands.add_parser("gateway")
    gw.add_argument("action", choices=["up", "status", "key"])
    gw.add_argument("id", nargs="?")
    gw.add_argument("--delete", action="store_true")
    tn = commands.add_parser("tunnel")
    tn.add_argument("action", choices=["up", "status"])
    move = commands.add_parser("migrate-to-gateway")
    move.add_argument("id")
    move.add_argument("--model", help="<provider>/<model>, e.g. anthropic/claude-sonnet-4-5")
    move.add_argument("--budget", type=float, help="US dollars per month (above 0)")
    gone = commands.add_parser("remove-client")
    gone.add_argument("id")
    gone.add_argument("--confirm")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    info = {}
    audited = args.command in AUDITED and not (args.command == "generate" and args.dry_run) and not (args.command in ("gateway", "tunnel") and args.action == "status")
    if audited and getattr(args, "id", None) not in (None, "all") and not re.fullmatch(CLIENT_ID, args.id):
        audited = False  # an id that cannot exist addresses nothing
    try:
        code = run(root, args, info)
        outcome = "ok" if code == 0 else "failed"
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        code, outcome = 2, "refused"
    except UnicodeDecodeError:  # a file we did not read through read_utf8
        print("refused: a file the factory reads is not UTF-8; re-save it as UTF-8, or run `uv run factory.py doctor`", file=sys.stderr)
        code, outcome = 2, "refused"
    except Exception:
        if audited:
            audit_event(root, "cli", args.command, audit_client(args), "failed", "")
        raise
    if audited:
        audit_event(root, "cli", args.command, audit_client(args), outcome, info.get("summary", "") if outcome == "ok" else audit_summary(args, False))
    return code


AUDITED = {"new-client", "generate", "start", "stop", "restart", "allow", "backup", "restore", "remove-client", "gateway", "tunnel", "migrate-to-gateway"}


def audit_client(args):
    return "all" if getattr(args, "all", False) else getattr(args, "id", None)


def audit_summary(args, ok):
    """Names and counts only, never values: a refused command may have been given a pasted key."""
    c = args.command
    if c == "new-client":
        return " ".join(filter(None, [f"preset {args.preset}" if ok and args.preset else "", f"connector {args.connector}" if ok and args.connector else "",
                                      f"budget {args.monthly_budget:g}" if ok and args.monthly_budget is not None else ""]))
    if c == "allow":
        n = len(args.values) + (1 if args.file else 0)
        if ok and args.values and not args.file and len(args.values) <= 5:
            return f"{args.action} {', '.join(v.strip().lower() for v in args.values)}"  # emails: the owner's own record
        return f"{args.action} {'entries from a file' if args.file else f'{n} entries'}"
    if c == "backup":
        return ("all" if args.all else "") + (f" keep {args.keep}" if args.keep is not None and args.keep >= 1 else "")
    if c == "tunnel":
        return args.action
    if c == "gateway":
        return "delete key" if args.action == "key" and args.delete else args.action
    if c == "generate":
        return "force" if args.force else ""
    if c == "migrate-to-gateway":
        return f"budget {args.budget:g}" if ok and args.budget is not None else ""
    return ""


def run(root, args, info):
    info["summary"] = audit_summary(args, True)
    if args.command == "new-client":
        new_client(root, args)
    elif args.command == "generate":
        generate(root, args.id, args.dry_run, args.force)
        if not args.dry_run:
            print(f"generated data/clients/{args.id}")
    elif args.command == "drift":
        found = drift(root, args.id)
        print("\n".join(f"{kind}: {message}" for kind, message in found) or "no drift")
        return 1 if any(kind == "changed" for kind, _ in found) else 0
    elif args.command == "migrate-to-gateway":
        migrate_to_gateway(root, args.id, args.model, args.budget)
    elif args.command == "restart":
        restart(root, args.id)
    elif args.command == "stop":
        print(f"{args.id} {'stopped' if stop(root, args.id) else 'was not running'}")
    elif args.command == "start":
        print(f"{args.id} listening on the docker host at 127.0.0.1:{start(root, args.id)}")
    elif args.command == "list" or (args.command == "status" and not args.id):
        return list_clients(root)
    elif args.command == "status":
        state, port = status(root, args.id)
        print(f"{args.id}  {state}" + (f"  127.0.0.1:{port}" if port else ""))
        return 0 if not state.startswith(("unhealthy", "starting")) else 1
    elif args.command == "logs":
        app = list(app_roles(load(root, args.id)))
        logs(root, args.id, args.tail, (["gate"] if args.gate else []) + (app if args.app_only else []) or ["gate", *app])
    elif args.command == "backup":
        if args.keep is not None and args.keep < 1:
            raise Refused("--keep must be a whole number, 1 or more")
        if bool(args.id) == args.all:
            raise Refused("usage: backup <id> [--keep N]   or   backup --all [--keep N]")
        if args.all:
            results = backup_all(root, args.keep)
            bad = sum(1 for r in results if r[2])
            info["summary"] += f": {len(results) - bad} ok, {bad} failed"
            return 1 if bad else 0
        final = backup(root, args.id, args.keep)
        print(f"backup: {final} ({final.stat().st_size} bytes)\n  restore it with: uv run factory.py restore {args.id} {final}")
    elif args.command == "backups":
        show_backups(root, args.id)
    elif args.command == "health":
        return show_health(root, args.json)
    elif args.command == "presets":
        show_presets(root)
    elif args.command == "audit":
        show_audit(root, args.id, args.tail)
    elif args.command == "restore":
        restore(root, args.id, args.file, args.confirm, args.from_other)
    elif args.command == "gateway":
        if args.action == "key":
            if not args.id or not re.fullmatch(CLIENT_ID, args.id):
                raise Refused("usage: gateway key <client id> [--delete]")
            gateway_key(root, args.id, args.delete)
        elif args.action == "up":
            gateway_up(root)
        else:
            return gateway_status(root)
    elif args.command == "tunnel":
        if args.action == "status":
            return tunnel_status(root)
        counts = {}
        code = tunnel_up(root, counts)
        info["summary"] = f"up: {counts['ok']} connected, {counts['bad']} not connected"
        return code
    elif args.command == "allow":
        if not args.values and not args.file:
            raise Refused("usage: allow <id> add|remove <email-or-domain> [...]  or  allow <id> add --file <list> [--invite] [--skip-bad]")
        if args.skip_bad and not args.file:
            raise Refused("--skip-bad goes with --file")
        return allow(root, args.id, args.action, args.values, file=args.file, invite=args.invite, skip_bad=args.skip_bad)
    elif args.command == "welcome":
        welcome(root, args.id)
    elif args.command == "check":
        return check(root, args.id)
    elif args.command == "doctor":
        return doctor(root)
    else:
        remove_client(root, args.id, args.confirm)
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):  # an old Windows console or a redirect may not know the arrows
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    sys.exit(main())
