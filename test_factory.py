# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""uv run test_factory.py   (no Docker needed: factory.docker is replaced by a fake that records calls)"""

import contextlib
import io
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import unittest
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

import factory
import invites

REAL_DOCKER = factory.docker  # before Base replaces it with the fake
TEMP = factory.ROOT / "data" / "test_factory"  # git-ignored
GOOD = yaml.safe_load((factory.ROOT / "examples/client.yml").read_text(encoding="utf-8"))
SECRET = "sk-test-DoNotPrint-8f3a"
CLERK_SECRET, CLERK_JWT = "sk_test_ClerkDoNotPrint9", "jwtkey-DoNotPrint-77"
ENV_NAMES = ("FACTORY_DOCKER_HOST", "SAMPLE_API_KEY", "OTHER_API_KEY", "CLERK_SECRET_KEY_SAMPLE", "CLERK_JWT_KEY_SAMPLE", "FACTORY_ALLOW_DEV_AUTH")


class FakeDocker:
    """Records every call; pretends containers, networks and the image exist once created."""

    def __init__(self):
        self.calls, self.files, self.have, self.nets, self.image = [], {}, set(), set(), False
        self.inputs = []  # (docker args, bytes fed on stdin) for every call that had some
        self.exec_out = b"200 401 200"
        self.created = {}  # container name -> its `docker create` arguments
        self.fail = {}  # docker verb -> (returncode, stderr): make that verb fail
        self.volumes, self.state = set(), {}  # state: container name -> docker state, default "running" for every name in `have`
        self.tar, self.stdin_seen = tar_bytes("./config.yaml", "./workspace/x"), None  # what a backup's `tar` prints; what a restore was fed

    def __call__(self, args, env_extra=None, input=None, check=True, stdout=None, stdin=None):
        a = list(args)
        self.calls.append((a, dict(env_extra or {})))
        if input is not None:
            self.inputs.append((a, input))
        rc, out, err = 0, b"", b""
        if a[0] in self.fail:
            rc, err = self.fail[a[0]]
        elif a[:2] == ["image", "inspect"]:
            rc = 0 if self.image else 1
        elif a[0] == "build":
            self.image = True
        elif a[:2] == ["network", "inspect"]:
            rc = 0 if a[2] in self.nets else 1
        elif a[:2] == ["network", "create"]:
            self.nets.add(a[-1])
        elif a[:2] == ["volume", "create"]:
            self.volumes.add(a[2])
        elif a[:2] == ["volume", "inspect"]:
            rc, err = (0, b"") if a[2] in self.volumes else (1, b"Error response from daemon: get " + a[2].encode() + b": No such volume: " + a[2].encode())
        elif a[:2] == ["volume", "rm"]:
            self.volumes.discard(a[2])
        elif a[0] == "ps":
            prefix = a[a.index("--filter") + 1].removeprefix("name=^")
            out = "".join(f"{n}\t{self.state.get(n, 'running')}\n" for n in sorted(self.have) if n.startswith(prefix)).encode()
        elif a[0] == "run" and a[-3:-1] == ["python", "/app/oidc.py"]:  # the gate's one-off certificate maker
            out = b"-----BEGIN PRIVATE KEY-----\nFAKE-OIDC-KEY\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n"
        elif a[0] == "run" and stdout is not None:  # a backup: tar writes the archive to the file
            stdout.write(self.tar)
        elif a[0] == "run" and stdin is not None:  # a restore: the file is fed to tar
            self.stdin_seen = stdin.read()
        elif a[0] == "create" or a[:2] == ["run", "-d"]:  # run -d: the gateway container
            self.have.add(a[a.index("--name") + 1])
            self.created[a[a.index("--name") + 1]] = a
        elif a[0] == "inspect" and len(a) > 2 and "Labels" in a[2]:  # "<running> <label factory.gateway>"
            made = self.created.get(a[-1])
            label = next((x.split("=", 1)[1] for x in made or [] if x.startswith(("factory.gateway=", "factory.tunnel="))), "")
            rc, out, err = (0, f"true {label}".encode(), b"") if a[-1] in self.have else (1, b"", b"Error: No such object: " + a[-1].encode())
        elif a[0] == "rm":
            self.have -= set(a[2:])
        elif a[:3] == ["inspect", "-f", "{{json .Config.Env}}"]:  # the env the container was created with
            made = self.created.get(a[-1])
            rc, out, err = (0, json.dumps([made[i + 1] for i, x in enumerate(made) if x == "-e"]).encode(), b"") if made else (
                1, b"", b"Error: No such object: " + a[-1].encode())
        elif a[0] == "inspect":
            rc, out, err = (0, b"true", b"") if a[-1] in self.have else (1, b"", b"Error: No such object: " + a[-1].encode())
        elif a[0] == "cp":
            if a[1].startswith("fac-"):  # read back as a tar stream
                name, _, path = a[1].partition(":")
                if name in self.have and path in self.files:
                    buffer = io.BytesIO()
                    with tarfile.open(fileobj=buffer, mode="w") as tar:
                        info = tarfile.TarInfo(Path(path).name)
                        info.size = len(self.files[path])
                        tar.addfile(info, io.BytesIO(self.files[path]))
                    out = buffer.getvalue()
                else:
                    rc = 1
            elif Path(a[1]).is_file():
                self.files[a[2].partition(":")[2]] = Path(a[1]).read_bytes()
            else:
                self.files[a[2].partition(":")[2] + "/"] = b""
        elif a[0] == "exec":
            out = self.exec_out
        elif a[0] == "logs":
            rc, out, err = (0, b"log of " + a[-1].encode(), b"") if a[-1] in self.have else (1, b"", b"Error: No such container: " + a[-1].encode())
        return factory.finish(factory.Done(rc, out, err), a, check)

    def verbs(self):
        return [" ".join(a[:2]) for a, _ in self.calls]


def tar_bytes(*names):
    """A .tar.gz holding one small file per name (names such as '../x' are allowed on purpose)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    return buffer.getvalue()


def write_client(**changes):
    cfg = json.loads(json.dumps(GOOD))
    for dotted, value in changes.items():
        *parents, key = dotted.split("__")
        node = cfg
        for parent in parents:
            node = node[parent]
        node.pop(key, None) if value is None else node.update({key: value})
    path = TEMP / "clients/sample/client.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")


def make_link(link, target):
    """A symlink, or on Windows a junction; False when the OS allows neither."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
        return not done.returncode


def remove_link(link):
    link.rmdir() if os.name == "nt" and link.is_dir() else link.unlink()


def cli(*args, root=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = factory.main(list(args), root=root or TEMP)
    return code, out.getvalue() + err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TEMP, ignore_errors=True)
        write_client()
        for name in ENV_NAMES:
            os.environ.pop(name, None)
        os.environ.update(SAMPLE_API_KEY=SECRET, FACTORY_ALLOW_DEV_AUTH="1", FACTORY_DOCKER_HOST="ssh://my-server")  # a server; never what this PC's .env says
        self.addCleanup(lambda: [os.environ.pop(n, None) for n in ENV_NAMES])
        (TEMP / "gate").mkdir()
        (TEMP / "gate/Dockerfile").write_text("FROM scratch\n")
        (TEMP / "skills/hello").mkdir(parents=True)
        (TEMP / "skills/hello/SKILL.md").write_text("---\nname: hello\n---\nHi\n")
        self.client = TEMP / "data/clients/sample"
        self.fake = FakeDocker()
        patcher = mock.patch.object(factory, "docker", self.fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def refused(self, label, *args, why=None, root=None):
        code, output = cli(*args, root=root)
        self.assertEqual(code, 2, output)
        self.assertNotIn(SECRET, output)
        if why:
            self.assertIn(why, output)
        print(f"  refused, {label}: {output.strip().splitlines()[-1][:100]}")


class Schema(Base):
    def test_wrong_input_is_rejected_without_echoing_it(self):
        wrong = {
            "old hermes version": {"hermes_version": "0.1.0"},
            "unknown auth provider": {"auth__provider": "okta"},
            "nobody allowed": {"auth__allowed_emails": None},
            "wildcard domain": {"auth__allowed_domains": ["*"]},
            "key pasted as key_ref": {"ai__key_ref": SECRET},
            "credential in base_url": {"ai__base_url": f"https://u:{SECRET}@host/v1"},
            "query string in base_url": {"ai__base_url": f"https://host/v1?key={SECRET}"},
            "no base_url": {"ai__base_url": None},
            "base_url on a fixed connector": {"ai__connector": "anthropic"},
            "unknown connector": {"ai__connector": "llama"},
            "hostname with scheme": {"hostname": "https://client-a.example"},
            "bad egress entry": {"egress_allow": ["api.github.com"]},
            "cloudflare without its block": {"auth__provider": "cloudflare-access"},
            "clerk block on dev provider": {"auth__clerk": {"publishable_key": "pk_test_x", "secret_key_ref": "CLERK_X"}},
            "live clerk publishable key": {"auth__provider": "clerk", "auth__clerk": {"publishable_key": "pk_live_abc", "secret_key_ref": "CLERK_X"}},
            "skill not ours": {"skills": ["some-community-skill"]},
            "unknown key": {"ai__api_key": SECRET},
            "other folder's id": {"id": "other"},
            "port out of range": {"ai__base_url": "http://fac-mock:99999/v1"},
        }
        for label, changes in wrong.items():
            with self.subTest(label):
                write_client(**changes)
                self.refused(label, "generate", "sample", "--dry-run")
        self.refused("path in id", "generate", "../sample")
        self.assertFalse((TEMP / "data").exists())

    def test_reserved_env_names_are_refused_but_clerk_secret_key_is_fine(self):
        for name in ("DOCKER_HOST", "GATE_HERMES_TOKEN", "HERMES_HOME", "FACTORY_DOCKER_HOST", "FACTORY_MODEL_KEY", "PATH", "PATHEXT", "HOME",
                     "USERPROFILE", "SYSTEMROOT", "SSH_AUTH_SOCK", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
            with self.subTest(name):
                write_client(ai__key_ref=name)
                self.refused(f"key_ref {name}", "generate", "sample", "--dry-run", why=f"ai.key_ref: {name} is reserved")
                write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": name})
                self.refused(f"secret_key_ref {name}", "generate", "sample", "--dry-run", why="auth.clerk.secret_key_ref")
                write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_X", "jwt_key_ref": name})
                self.refused(f"jwt_key_ref {name}", "generate", "sample", "--dry-run", why="auth.clerk.jwt_key_ref")
        self.assertTrue(factory.RESERVED_ENV.match("path"))  # any case
        for name in ("ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"):  # only the gate sees the key now
            write_client(ai__key_ref=name)
            self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0, name)
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY",
                                                          "jwt_key_ref": "CLERK_JWT_KEY"}, ai__key_ref="PATHS_API_KEY")
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)

    def test_utf16_client_yml_is_named_not_blamed_on_env(self):
        (TEMP / "clients/sample/client.yml").write_bytes(yaml.safe_dump(GOOD).encode("utf-16"))
        for args in (("generate", "sample", "--dry-run"), ("start", "sample"), ("allow", "sample", "add", "a@example.com")):
            code, output = cli(*args)
            self.assertEqual(code, 2, output)
            self.assertIn("client.yml is not UTF-8", output)
            self.assertNotIn(".env", output)
        self.assertEqual(cli("remove-client", "sample", "--confirm", "sample")[0], 0)  # still removable
        print("  refused, UTF-16 client.yml: names client.yml")

    def test_connector_mapping_and_dry_run(self):
        code, output = cli("generate", "sample", "--dry-run")
        self.assertEqual(code, 0, output)
        self.assertFalse((TEMP / "data").exists())
        modes = {"anthropic": "anthropic_messages"}
        for connector, (upstream, header, mode) in factory.CONNECTORS.items():
            cfg = json.loads(json.dumps(GOOD))
            cfg["ai"]["connector"] = connector
            if upstream:
                cfg["ai"].pop("base_url")
            config = yaml.safe_load(factory.render(cfg)["config.yaml"])
            # every connector: Hermes talks plain HTTP to its own gate with a token, never to the vendor, never with the vendor's key name
            self.assertEqual(config["model"], {"default": "mock", "provider": "custom", "base_url": "http://fac-sample-gate:3129",
                                               "api_mode": modes.get(connector, "chat_completions"), "key_env": "FACTORY_MODEL_KEY"})
            self.assertEqual(mode, modes.get(connector, "chat_completions"))
            self.assertEqual(header, "x-api-key" if connector == "anthropic" else "authorization")
            self.assertNotIn("SAMPLE_API_KEY", factory.render(cfg)["config.yaml"])
        other = json.loads(json.dumps(GOOD))
        other["id"] = "other"
        self.assertIn("http://fac-other-gate:3129", factory.render(other)["config.yaml"])  # the gate's name follows the client id
        config = yaml.safe_load(factory.render(GOOD)["config.yaml"])
        self.assertEqual(config["webapp"], {"enabled": True, "host": "0.0.0.0", "port": 9120, "public_url": "https://client-a.example"})
        self.assertEqual(config["terminal"], {"backend": "local", "cwd": "/opt/data/workspace"})
        self.assertEqual(config["telemetry"], {"shared_metrics": {"enabled": False, "send": False, "offer_version": 2}})  # no usage-stats question for staff
        self.assertIn("telemetry", factory.OWNED)
        self.assertEqual(factory.render(GOOD)["SOUL.md"], "# Client instructions\n\nTone: Plain, friendly and brief.\n")
        write_client(ai__connector="byo", ai__base_url="https://gw.example/v1")  # no port: fine
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)
        write_client(ai__connector="byo", ai__base_url="https://gw.example:0/v1")
        self.refused("port zero", "generate", "sample", "--dry-run", why="invalid port")

    def test_generate_refuses_hand_edits_unless_forced(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        (self.client / "SOUL.md").write_text("edited", encoding="utf-8")
        self.refused("hand-edited SOUL.md", "generate", "sample", why="--force")
        self.assertEqual(cli("generate", "sample", "--force")[0], 0)
        self.assertIn("Tone:", (self.client / "SOUL.md").read_text(encoding="utf-8"))


class Run(Base):
    def test_start_sequence_and_no_secret_in_args_or_files(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        code, output = cli("start", "sample")
        self.assertEqual(code, 0, output)
        verbs = self.fake.verbs()
        self.assertEqual([verbs[0], verbs[1].split()[0]], ["image inspect", "build"])  # image missing: build it
        self.assertTrue(self.fake.calls[1][0][2].startswith("factory-gate:") and len(self.fake.calls[1][0][2]) == len("factory-gate:") + 12)
        hermes = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-hermes" in a)
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertEqual(hermes[hermes.index("--network") + 1], "fac-sample-int")
        self.assertIn("fac-sample-data:/opt/data", hermes)
        self.assertEqual(hermes[-2:], ["gateway", "run"])
        for name in ("NO_PROXY", "no_proxy"):  # the relay is reached directly
            self.assertIn(f"{name}=localhost,127.0.0.1,fac-sample-gate", hermes)
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            self.assertIn(f"{name}=http://fac-sample-gate:3128", hermes)
        self.assertEqual(gate[gate.index("--network") + 1], "fac-sample-edge")
        for container in (hermes, gate):  # both survive a docker host reboot
            self.assertEqual(container[container.index("--restart") + 1], "unless-stopped")
        self.assertIn("127.0.0.1:3200:8080", gate)
        self.assertIn("FACTORY_ALLOW_DEV_AUTH=1", gate)
        self.assertIn(["network", "create", "--internal", "fac-sample-int"], [a for a, _ in self.fake.calls])
        self.assertIn(["network", "create", "fac-sample-edge"], [a for a, _ in self.fake.calls])
        self.assertIn(["network", "connect", "fac-sample-int", "fac-sample-gate"], [a for a, _ in self.fake.calls])
        # config pushed before Hermes starts; gate only after Hermes
        pushed = [i for i, (a, _) in enumerate(self.fake.calls) if a[0] == "cp" and a[2].startswith("fac-sample-hermes")]
        started = [i for i, (a, _) in enumerate(self.fake.calls) if a[0] == "start"]
        self.assertLess(max(pushed), started[0])
        self.assertEqual([self.fake.calls[i][0][1] for i in started], ["fac-sample-hermes", "fac-sample-gate"])
        self.assertIn("/opt/data/config.yaml", self.fake.files)
        # gate config: the model is relayed by the gate, so its endpoint is NOT in egress; no secrets
        gate_config = json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])
        self.assertEqual(gate_config["egress_allow"], [])
        self.assertEqual(gate_config["model"], {"upstream": "http://fac-mock:3199/v1", "key_env": "SAMPLE_API_KEY", "header": "authorization", "port": 3129})
        self.assertEqual(gate_config["client_name"], GOOD["name"])  # shown on the gate's refusal pages
        self.assertNotIn("contact", gate_config)  # optional: the gate has its own default
        self.assertEqual(gate_config["upstream"], "http://fac-sample-hermes:9120")
        self.assertEqual(gate_config["allow_file"], "/tmp/factory-allow.json")
        # the allow file goes into the gate after it is created and before it starts
        order = [a for a, _ in self.fake.calls]
        made = order.index(gate)
        copied = next(i for i, a in enumerate(order) if a[0] == "cp" and a[2] == "fac-sample-gate:/tmp/factory-allow.json")
        self.assertTrue(made < copied < order.index(["start", "fac-sample-gate"]))
        self.assertEqual(json.loads(self.fake.files["/tmp/factory-allow.json"]),
                         {"allowed_emails": ["owner@example.com"], "allowed_domains": []})
        # secrets: only in the subprocess env, by name
        token = next(e["HERMES_DASHBOARD_SESSION_TOKEN"] for a, e in self.fake.calls if "HERMES_DASHBOARD_SESSION_TOKEN" in e)
        envs = [e for _, e in self.fake.calls]
        hermes_env = next(e for a, e in self.fake.calls if a == hermes)
        gate_env = next(e for a, e in self.fake.calls if a == gate)
        model_token = hermes_env["FACTORY_MODEL_KEY"]
        self.assertTrue(any(e.get("GATE_HERMES_TOKEN") == token for e in envs))
        self.assertIn("FACTORY_MODEL_KEY", hermes)  # by name; the value is only in env_extra
        # the real key reaches the gate only; Hermes holds a random token that the gate also holds
        self.assertNotIn("SAMPLE_API_KEY", hermes)
        self.assertNotIn(SECRET, hermes_env.values())
        self.assertGreaterEqual(len(model_token), 32)
        self.assertNotEqual(model_token, token)
        self.assertEqual(gate_env["GATE_MODEL_TOKEN"], model_token)
        self.assertEqual(gate_env["SAMPLE_API_KEY"], SECRET)
        for name in ("GATE_MODEL_TOKEN", "SAMPLE_API_KEY"):
            self.assertEqual(gate[gate.index(name) - 1], "-e")
        for needle in (SECRET, token, model_token):
            self.assertNotIn(needle, json.dumps([a for a, _ in self.fake.calls]))
            for path in TEMP.rglob("*"):
                if path.is_file():
                    self.assertNotIn(needle.encode(), path.read_bytes(), path)
            self.assertNotIn(needle, output)
        self.assertEqual(cli("status", "sample"), (0, "sample  running  127.0.0.1:3200\n"))
        # restart: image exists now (no second build), old containers removed first
        self.fake.calls.clear()
        self.assertEqual(cli("restart", "sample")[0], 0)
        again = next(e for a, e in self.fake.calls if a[0] == "create" and "fac-sample-hermes" in a)["FACTORY_MODEL_KEY"]
        self.assertNotEqual(again, model_token)  # a fresh token per start
        self.assertEqual(next(e for a, e in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)["GATE_MODEL_TOKEN"], again)
        self.assertNotIn("build", [a[0] for a, _ in self.fake.calls])
        self.assertLess(self.fake.verbs().index("stop fac-sample-gate"), self.fake.verbs().index("rm -fv"))
        self.assertIn(["rm", "-fv", "fac-sample-gate", "fac-sample-hermes"], [a for a, _ in self.fake.calls])

    def test_a_restart_that_would_be_refused_leaves_the_company_running(self):
        self.assertEqual([cli("generate", "sample")[0], cli("start", "sample")[0]], [0, 0])
        for name in ("config.yaml", "applied/config.yaml"):  # what an older factory wrote
            (self.client / name).write_text("model: {}\n", encoding="utf-8")
        self.fake.calls.clear()
        self.refused("restart with files of an older factory", "restart", "sample", why="generate sample")
        self.assertEqual([v for v in self.fake.verbs() if v.startswith(("stop", "rm"))], [])

    def test_restart_warns_only_when_something_is_running(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        code, output = cli("restart", "sample")  # nothing running yet: no warning
        self.assertEqual(code, 0, output)
        self.assertNotIn("warning", output)
        code, output = cli("restart", "sample")
        self.assertEqual(code, 0, output)
        line = next(l for l in output.splitlines() if l.startswith("warning"))
        print(f"  warned before restarting: {line[:100]}")
        self.assertIn("signs everyone out", line)
        self.assertIn("reset", line)
        self.assertIn("drift sample", line)
        self.assertLess(output.index("warning"), output.index("stopped"))
        self.assertNotIn("warning", cli("stop", "sample")[1])
        self.fake.have = {"fac-sample-gate", "fac-sample-hermes"}
        self.assertIn("warning", cli("start", "sample")[1])  # start replaces running containers too

    def test_refuses_to_start(self):
        self.refused("not generated", "start", "sample", why="generate sample` first")
        self.assertEqual(cli("generate", "sample")[0], 0)
        os.environ.pop("SAMPLE_API_KEY")
        self.refused("key missing", "start", "sample", why="set SAMPLE_API_KEY")
        os.environ["SAMPLE_API_KEY"] = SECRET
        os.environ.pop("FACTORY_ALLOW_DEV_AUTH")
        self.refused("dev auth without the env var", "start", "sample", why="FACTORY_ALLOW_DEV_AUTH=1")
        os.environ["FACTORY_ALLOW_DEV_AUTH"] = "1"
        (self.client / "config.yaml").write_text("hand-edited\n", encoding="utf-8")
        self.refused("generated file edited", "start", "sample", why="generate sample` first")
        write_client(settings__tone="Changed after generate.")
        self.refused("client.yml changed after generate", "start", "sample", why="generate sample` first")
        self.assertEqual(self.fake.calls, [])  # nothing reached docker

    def test_shared_key_ref_is_refused(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        (TEMP / "clients/twin").mkdir()
        (TEMP / "clients/twin/client.yml").write_text("ai: {key_ref: SAMPLE_API_KEY}\n")
        self.refused("two clients, one key_ref", "start", "sample", why="also uses SAMPLE_API_KEY")
        self.refused("new client reusing a key_ref", "new-client", "third", "--name", "Third", "--hostname", "c.example", "--auth", "dev",
                     "--connector", "anthropic", "--model", "m", "--key-ref", "SAMPLE_API_KEY", "--allow-email", "a@example.com",
                     why="also uses SAMPLE_API_KEY")
        self.assertFalse((TEMP / "clients/third").exists())
        self.assertEqual(self.fake.calls, [])

    def test_clerk_keys_and_dev_keys(self):
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY_SAMPLE",
                                                          "jwt_key_ref": "CLERK_JWT_KEY_SAMPLE"})
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.refused("clerk secret not set", "start", "sample", why="set CLERK_SECRET_KEY_SAMPLE")
        os.environ["CLERK_SECRET_KEY_SAMPLE"] = "sk_live_" + CLERK_SECRET
        self.refused("live clerk secret", "start", "sample", why="development key")
        self.assertNotIn("sk_live_", cli("start", "sample")[1])
        os.environ.update(CLERK_SECRET_KEY_SAMPLE=CLERK_SECRET, CLERK_JWT_KEY_SAMPLE=CLERK_JWT)
        self.assertEqual(cli("start", "sample")[0], 0)
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertIn("CLERK_SECRET_KEY_SAMPLE", gate)
        self.assertNotIn("FACTORY_ALLOW_DEV_AUTH=1", gate)
        config = json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])
        self.assertEqual(config["clerk"], {"publishable_key": "pk_test_abc", "secret_key_env": "CLERK_SECRET_KEY_SAMPLE",
                                           "jwt_key_env": "CLERK_JWT_KEY_SAMPLE"})
        self.assertTrue(any(e.get("CLERK_SECRET_KEY_SAMPLE") == CLERK_SECRET for _, e in self.fake.calls))
        for needle in (CLERK_SECRET, CLERK_JWT, SECRET):
            self.assertNotIn(needle, json.dumps([a for a, _ in self.fake.calls]))
            for path in TEMP.rglob("*"):
                if path.is_file():
                    self.assertNotIn(needle.encode(), path.read_bytes(), path)

    def test_own_skill_and_extra_egress(self):
        write_client(skills=["hello"], egress_allow=["api.github.com:443", "fac-mock:3199"], ai__connector="anthropic", ai__base_url=None)
        os.environ["SAMPLE_API_KEY"] = SECRET
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        calls = [a for a, _ in self.fake.calls]
        self.assertIn(["cp", str(self.client / "skills") + os.sep + ".", "fac-sample-hermes:/opt/data/skills"], calls)  # contents, so no nesting
        self.assertFalse(any(a[0] == "cp" and a[1].endswith("hello") for a in calls))
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        config = json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])
        self.assertEqual(config["egress_allow"], ["api.github.com:443", "fac-mock:3199"])  # the model endpoint is not added
        self.assertEqual(config["model"], {"upstream": "https://api.anthropic.com", "key_env": "SAMPLE_API_KEY", "header": "x-api-key", "port": 3129})
        hermes = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-hermes" in a)
        self.assertNotIn("ANTHROPIC_API_KEY", hermes)
        self.assertIn("api_mode: anthropic_messages", self.fake.files["/opt/data/config.yaml"].decode())

    def test_gate_model_block_for_every_connector(self):
        want = {"deepseek": ("https://api.deepseek.com/v1", "authorization"), "openrouter": ("https://openrouter.ai/api/v1", "authorization"),
                "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "authorization"),
                "anthropic": ("https://api.anthropic.com", "x-api-key")}
        for connector, (upstream, header) in want.items():
            with self.subTest(connector):
                write_client(ai__connector=connector, ai__base_url=None)
                self.assertEqual(cli("generate", "sample")[0], 0)
                self.fake.calls.clear()
                self.assertEqual(cli("start", "sample")[0], 0)
                gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
                config = json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])
                self.assertEqual(config["model"], {"upstream": upstream, "key_env": "SAMPLE_API_KEY", "header": header, "port": 3129})
        write_client(ai__connector="byo", ai__base_url="https://gw.example/v1/")  # trailing slash: the relay wants none
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.calls.clear()
        self.assertEqual(cli("start", "sample")[0], 0)
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertEqual(json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])["model"]["upstream"], "https://gw.example/v1")

    def test_skills_are_cleared_then_copied_without_nesting(self):
        write_client(skills=["hello"])
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        run = next(a for a, _ in self.fake.calls if a[0] == "run")
        self.assertEqual(run[:7], ["run", "--rm", "--user", "0", "-v", "fac-sample-data:/opt/data", "--entrypoint"])
        self.assertIn(factory.HERMES_IMAGES["1.0.3"], run)
        self.assertEqual(run[-1], "mkdir -p /opt/data/skills /opt/data/workspace && cd /opt/data/skills && rm -rf -- hello")
        order = [a for a, _ in self.fake.calls]
        self.assertTrue(order.index(["rm", "-fv", "fac-sample-gate", "fac-sample-hermes"]) < order.index(run)
                        < next(i for i, a in enumerate(order) if a[0] == "create" and "fac-sample-hermes" in a))
        self.assertEqual(json.loads((self.client / "state.json").read_text(encoding="utf-8"))["skills"], ["hello"])
        self.assertEqual(json.loads((self.client / "state.json").read_text(encoding="utf-8"))["port"], 3200)
        # the list is emptied: the old skill is still removed, nothing is copied, bundled skills are not touched
        write_client(skills=[])
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.calls.clear()
        self.assertEqual(cli("restart", "sample")[0], 0)
        run = next(a for a, _ in self.fake.calls if a[0] == "run")
        self.assertTrue(run[-1].endswith("rm -rf -- hello"), run)
        self.assertFalse(any(a[0] == "cp" and "skills" in a[1] for a, _ in self.fake.calls))
        self.assertEqual(json.loads((self.client / "state.json").read_text(encoding="utf-8"))["skills"], [])
        self.fake.calls.clear()
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual(next(a for a, _ in self.fake.calls if a[0] == "run")[-1], "mkdir -p /opt/data/skills /opt/data/workspace")

    def test_gate_tag_follows_the_gate_files(self):
        tag = factory.gate_tag(TEMP)
        self.assertEqual(tag, factory.gate_tag(TEMP))
        (TEMP / "gate/gate.py").write_text("print('x')\n")
        self.assertNotEqual(tag, factory.gate_tag(TEMP))
        shutil.rmtree(TEMP / "gate")
        with self.assertRaises(factory.Refused):
            factory.gate_tag(TEMP)
        print("  refused, no gate/ folder: gate/ is missing or empty")

    def test_status_reports_trouble(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("status", "sample"), (0, "sample  stopped\n"))
        self.assertEqual(cli("start", "sample")[0], 0)
        self.fake.exec_out = b"200 200 200"  # gate lets an unauthenticated request through
        code, output = cli("status", "sample")
        print(f"  refused, open gate: {output.strip()[:100]}")
        self.assertEqual(code, 1)
        self.fake.exec_out, self.fake.have = b"200 302 200", {"fac-sample-gate"}
        code, output = cli("status", "sample")  # hermes missing
        self.assertEqual(code, 1)
        self.assertIn("hermes is not running", output)
        self.assertEqual(self.fake.calls[-1][0][0], "ps")  # no probe: one ps was enough
        self.fake.have = {"fac-sample-gate", "fac-sample-hermes"}
        self.assertEqual(cli("status", "sample")[0], 0)  # 302 is fine
        self.fake.exec_out = b"200 401 503"  # Hermes still starting behind a healthy gate
        code, output = cli("status", "sample")
        print(f"  refused, Hermes not ready: {output.strip()[:100]}")
        self.assertEqual(code, 1)
        self.assertIn("starting", output)

    def test_new_client_writes_validates_and_starts(self):
        base = ("new-client", "acme", "--name", "Acme Ltd", "--hostname", "acme.example", "--auth", "cloudflare-access", "--connector",
                "deepseek", "--model", "deepseek-chat", "--key-ref", "OTHER_API_KEY", "--allow-domain", "acme.example")
        os.environ["OTHER_API_KEY"] = SECRET
        self.refused("cloudflare without team domain", *base, why="auth.cloudflare")
        self.assertFalse((TEMP / "clients/acme").exists())
        self.refused("no allow-list", "new-client", "acme", "--name", "Acme", "--hostname", "acme.example", "--auth", "dev",
                     "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY")
        self.assertFalse((TEMP / "clients/acme").exists())
        self.refused("existing id", "new-client", "sample", "--name", "S", "--hostname", "x.example", "--auth", "dev", "--connector", "deepseek",
                     "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@example.com", why="already exists")
        self.refused("no --name", "new-client", "acme", "--hostname", "acme.example", "--auth", "dev", "--connector", "deepseek",
                     "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@example.com", why="--name is required")
        self.refused("blank --name", "new-client", "acme", "--name", "  ", "--hostname", "acme.example", "--auth", "dev",
                     "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@example.com", why="--name is required")
        self.assertFalse((TEMP / "clients/acme").exists())
        self.assertEqual(self.fake.calls, [])
        code, output = cli(*base, "--cf-team-domain", "https://acme.cloudflareaccess.com", "--cf-aud", "abc123")
        self.assertEqual(code, 0, output)
        self.assertIn("127.0.0.1:3200", output)  # sample has no state yet, so acme gets the first port
        self.assertTrue((TEMP / "data/clients/acme/applied/config.yaml").is_file())
        self.assertEqual(yaml.safe_load((TEMP / "clients/acme/client.yml").read_text(encoding="utf-8"))["name"], "Acme Ltd")
        self.assertIn("warning: no --contact", output)  # warned, not failed
        steps = output[output.index("Next steps for Acme Ltd:"):]
        print("  next steps:", steps.replace("\n", " / ")[:100].encode("ascii", "replace").decode())
        self.assertIn("acme.example -> http://127.0.0.1:3200", steps)
        self.assertIn("HTTP Host Header to acme.example (SETUP.md C.3)", steps)
        self.assertIn("Access application for acme.example allows the same people", steps)
        self.assertNotIn("Clerk", steps)
        self.assertIn("uv run factory.py check acme", steps)
        self.assertIn("uv run factory.py welcome acme", steps)
        self.assertNotIn(SECRET, output)
        os.environ.pop("OTHER_API_KEY")

    def test_broken_sibling_client_yml_is_skipped_with_a_warning(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        leak = "LEAKME-text-in-a-broken-file"
        for label, content in (("bad yaml", f"id: [\n{leak}\n"), ("a list", f"- {leak}\n"), ("ai is a string", f"ai: {leak}\n"),
                               ("key_ref is a list", f"ai: {{key_ref: [{leak}]}}\n")):
            with self.subTest(label):
                (TEMP / "clients/twin").mkdir(exist_ok=True)
                (TEMP / "clients/twin/client.yml").write_text(content, encoding="utf-8")
                code, output = cli("start", "sample")
                self.assertEqual(code, 0, output)
                self.assertEqual(output.count("not a readable client.yml"), 1, output)
                self.assertIn(str(TEMP / "clients/twin/client.yml"), output)
                self.assertNotIn(leak, output)
        (TEMP / "clients/twin/client.yml").write_bytes("ai: {key_ref: X}\n".encode("utf-16"))
        self.assertEqual(cli("start", "sample")[0], 0)

    def test_new_client_rolls_back_on_any_error_and_keeps_yml_when_start_fails(self):
        os.environ["OTHER_API_KEY"] = SECRET
        args = ("new-client", "acme", "--name", "Acme", "--contact", "h@a.example", "--hostname", "acme.example", "--auth", "dev",
                "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@acme.example")
        with mock.patch.object(factory, "generate", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                cli(*args)
        self.assertFalse((TEMP / "clients/acme").exists())
        self.assertFalse((TEMP / "data/clients/acme").exists())
        self.fake.fail["volume"] = (255, b"Cannot connect to the Docker daemon at ssh://x")
        code, output = cli(*args)
        self.assertEqual(code, 2, output)
        self.assertTrue(output.strip().endswith("client.yml is kept; fix the cause and run: uv run factory.py start acme"), output)
        self.assertTrue((TEMP / "clients/acme/client.yml").is_file())
        self.fake.fail = {}
        self.assertEqual(cli("start", "acme")[0], 0)

    def test_new_client_clerk_steps_and_contact(self):
        write_client()  # sample exists so the second client takes port 3201
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        os.environ.update(OTHER_API_KEY=SECRET, CLERK_SECRET_KEY_SAMPLE=CLERK_SECRET)
        code, output = cli("new-client", "beta", "--name", "Beta & Co", "--contact", "help@agency.example", "--hostname", "beta.example",
                           "--auth", "clerk", "--clerk-publishable-key", "pk_test_abc", "--clerk-secret-ref", "CLERK_SECRET_KEY_SAMPLE",
                           "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@beta.example")
        self.assertEqual(code, 0, output)
        self.assertNotIn("warning: no --contact", output)  # no warning when given
        self.assertIn('name the application exactly "Beta & Co"', output)
        self.assertIn("beta.example -> http://127.0.0.1:3201", output)
        self.assertIn("(SETUP.md D)", output)
        config = yaml.safe_load((TEMP / "clients/beta/client.yml").read_text(encoding="utf-8"))
        self.assertEqual(config["settings"]["contact"], "help@agency.example")
        self.assertNotIn(CLERK_SECRET, output)


class Drift(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.refused("not created yet", "drift", "sample", why="not created yet")
        self.assertEqual(cli("start", "sample")[0], 0)
        self.config = yaml.safe_load((self.client / "applied/config.yaml").read_text(encoding="utf-8"))

    def live(self, config=None, soul=None):
        self.fake.files["/opt/data/config.yaml"] = yaml.safe_dump(config or self.config).encode()
        if soul is not None:
            self.fake.files["/opt/data/SOUL.md"] = soul.encode()

    def test_no_drift_then_changed_and_added(self):
        self.assertEqual(cli("drift", "sample"), (0, "no drift\n"))
        self.config["dashboard"] = {"token": SECRET}  # added by Hermes: informational
        self.live()
        code, output = cli("drift", "sample")
        self.assertEqual((code, output), (0, "added: config.yaml: key 'dashboard' added\n"))
        del self.config["dashboard"]
        self.config["telemetry"]["shared_metrics"]["send"] = True  # the factory owns telemetry: staff turned sharing on
        self.live()
        code, output = cli("drift", "sample")
        self.assertEqual((code, output), (1, "changed: config.yaml: telemetry.shared_metrics.send changed\n"))
        self.config["telemetry"]["shared_metrics"]["send"] = False
        self.config["model"]["default"] = SECRET  # an owned key changed: exit 1, path only
        del self.config["terminal"]
        self.live()
        code, output = cli("drift", "sample")
        print("  drift:", output.strip().replace("\n", " / "))
        self.assertEqual(code, 1)
        self.assertIn("changed: config.yaml: model.default changed", output)
        self.assertIn("changed: config.yaml: terminal changed", output)
        self.assertNotIn(SECRET, output)
        self.live(soul="Tone: whatever\n")
        self.assertIn("changed: SOUL.md", cli("drift", "sample")[1])
        del self.fake.files["/opt/data/config.yaml"]
        self.assertIn("config.yaml: missing", cli("drift", "sample")[1])


class Remove(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)

    def test_confirmation_is_required(self):
        self.refused("wrong --confirm", "remove-client", "sample", "--confirm", "other", why="not confirmed")
        with mock.patch("builtins.input", return_value="nope"):
            self.refused("wrong typed id", "remove-client", "sample", why="not confirmed")
        self.assertEqual(self.fake.calls, [])
        self.assertTrue((TEMP / "clients/sample").exists() and self.client.exists())
        with mock.patch("builtins.input", return_value="sample"):
            self.assertEqual(cli("remove-client", "sample")[0], 0)
        self.assertFalse((TEMP / "clients/sample").exists() or self.client.exists())
        flat = [" ".join(a) for a, _ in self.fake.calls]
        self.assertEqual(flat, ["version --format {{.Server.Version}}", "rm -fv fac-sample-gate fac-sample-hermes fac-sample-chat fac-sample-db", "network rm fac-sample-int fac-sample-edge",
                                "volume rm fac-sample-data fac-sample-managed"])

    def test_manual_cleanup_is_listed_with_real_values(self):
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY_SAMPLE"})
        code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        print("  cleanup:", output.strip().splitlines()[-1][:100])
        self.assertIn("Delete the tunnel route for client-a.example", output)
        self.assertIn('Delete the Clerk application "Sample Client"', output)
        self.assertIn("Revoke the model key held in SAMPLE_API_KEY", output)
        self.assertIn("keep the chats first with `uv run factory.py backup sample`", output)
        self.assertIn("delete that line from .env", output)
        self.assertIn("CLERK_SECRET_KEY_SAMPLE", output)
        self.assertNotIn(SECRET, output)
        write_client(auth__provider="cloudflare-access", auth__cloudflare={"team_domain": "https://t.cloudflareaccess.com", "aud": "x"})
        output = cli("remove-client", "sample", "--confirm", "sample")[1]
        self.assertIn("Delete the Access application for client-a.example", output)
        (TEMP / "clients/sample").mkdir(parents=True)
        (TEMP / "clients/sample/client.yml").write_text("id: [\n")  # broken file: still removable, generic wording
        output = cli("remove-client", "sample", "--confirm", "sample")[1]
        self.assertIn("removed sample", output)
        self.assertIn("<hostname>", output)

    def test_path_guard_refuses_escapes(self):
        for label, path in (("dotdot", TEMP / "clients/sample/../../gate"), ("the folder itself", TEMP / "clients"),
                            ("grandchild", TEMP / "clients/sample/skills"), ("sibling of clients", TEMP / "skills"),
                            ("data root", TEMP / "data")):
            with self.subTest(label):
                with self.assertRaises(factory.Refused):
                    factory.guard(TEMP, path)
                print(f"  refused, guard {label}")
        self.assertEqual(factory.guard(TEMP, TEMP / "clients/sample"), (TEMP / "clients/sample").resolve())
        with self.assertRaises(factory.Refused):  # '..' inside the path is refused too
            factory.guard(TEMP, TEMP / "clients/x/../sample")

    def test_docker_unreachable_or_failing_keeps_the_folders(self):
        def kept(label, why):
            self.refused(label, "remove-client", "sample", "--confirm", "sample", why=why)
            self.assertTrue((TEMP / "clients/sample").exists() and self.client.exists())
        self.fake.fail["version"] = (1, b"error during connect: ssh: connect to host my-server port 22: Connection refused")
        kept("docker unreachable", "docker group")
        self.assertEqual(self.fake.verbs(), ["version --format"])  # nothing else was tried
        self.fake.fail = {"rm": (1, b"Error response from daemon: cannot remove container fac-sample-gate: removal already in progress")}
        kept("rm fails", "docker rm -fv failed")
        self.fake.fail = {"network": (1, b"Error response from daemon: network fac-sample-int has active endpoints")}
        kept("network rm fails", "docker network rm failed")
        self.fake.fail = {"volume": (1, b"Error response from daemon: remove fac-sample-data: volume is in use")}
        kept("volume rm fails", "docker volume rm failed")
        self.fake.fail = {"rm": (1, b"Error: No such container: fac-sample-gate\nError: No such container: fac-sample-hermes"),
                          "network": (1, b"Error: No such network: fac-sample-int\nError: No such network: fac-sample-edge"),
                          "volume": (1, b"Error response from daemon: get fac-sample-data: No such volume: fac-sample-data")}
        code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertFalse((TEMP / "clients/sample").exists() or self.client.exists())
        # newer docker CLI: daemon lines plus a bare "exit status 1"; fine when the objects were already gone ...
        write_client()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.fail = {"network": (1, b"Error response from daemon: network fac-sample-int not found\n"
                                         b"Error response from daemon: network fac-sample-edge not found\nexit status 1")}
        code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        # ... but a bare "exit status 1" alone, or next to a real error, is still a failure
        write_client()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.fail = {"network": (1, b"exit status 1")}
        kept("only exit status", "docker network rm failed")
        self.fake.fail = {"network": (1, b"Error response from daemon: network fac-sample-int not found\n"
                                         b"Error response from daemon: network fac-sample-edge has active endpoints\nexit status 1")}
        kept("one gone, one in use", "active endpoints")

    def test_folder_delete_errors_are_reported(self):
        def stuck(path, onexc=None, **kw):
            onexc(None, str(path), PermissionError("in use"))
        with mock.patch.object(factory.shutil, "rmtree", side_effect=stuck):
            code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 2, output)
        self.assertIn("could not be deleted", output)
        self.assertIn(str(TEMP / "clients" / "sample"), output)
        self.assertNotIn("removed sample", output)

    def test_link_inside_the_tree_is_refused(self):
        alias = TEMP / "clients/alias"
        if not make_link(alias, TEMP / "clients/sample"):
            self.skipTest("no symlink or junction possible here")
        try:
            self.assertTrue(factory.is_link(alias))
            with self.assertRaises(factory.Refused):
                factory.guard(TEMP, alias)
            self.refused("alias to a sibling", "remove-client", "alias", "--confirm", "alias", why="symlink or junction")
            self.assertTrue((TEMP / "clients/sample/client.yml").is_file())
        finally:
            remove_link(alias)
        data_alias = TEMP / "data/clients/alias"
        if make_link(data_alias, TEMP / "data/clients/sample"):
            try:
                self.refused("data alias", "remove-client", "alias", "--confirm", "alias", why="symlink or junction")
            finally:
                remove_link(data_alias)
        self.assertTrue(self.client.exists())

    def test_link_out_of_the_tree_is_refused(self):
        outside = TEMP / "precious"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep")
        shutil.rmtree(TEMP / "clients/sample")
        link = TEMP / "clients/sample"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError:  # no symlink right on Windows: try a junction
            done = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True)
            if done.returncode:
                self.skipTest("this OS refused both a symlink and a junction; the guard is tested with crafted paths above")
        self.refused("symlink or junction to elsewhere", "remove-client", "sample", "--confirm", "sample", why="symlink or junction")
        self.assertTrue((outside / "keep.txt").exists())
        self.assertEqual(self.fake.calls, [])  # refused before docker removed anything
        remove_link(link)


class Backups(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.folder = TEMP / "data/backups"

    def files(self):
        return sorted(p.name for p in self.folder.iterdir()) if self.folder.exists() else []

    def archive(self, *names):
        path = TEMP / "mine.tar.gz"
        path.write_bytes(tar_bytes(*names))
        return str(path)

    def test_backup_refuses_without_a_volume_or_docker(self):
        self.refused("no volume yet", "backup", "sample", why="start sample")
        self.assertEqual((self.files(), self.fake.verbs()), ([], ["volume inspect"]))
        self.fake.fail["volume"] = (255, b"Cannot connect to the Docker daemon at ssh://my-server")
        self.refused("docker unreachable", "backup", "sample", why="docker group")
        self.assertEqual(self.files(), [])
        self.refused("unknown client", "backup", "nope", why="no such file")

    def test_backup_pauses_a_running_agent_and_always_resumes_it(self):
        self.assertEqual(cli("start", "sample")[0], 0)
        self.fake.calls.clear()
        code, output = cli("backup", "sample")
        self.assertEqual(code, 0, output)
        (name,) = self.files()
        self.assertRegex(name, r"^sample-\d{8}-\d{6}\.tar\.gz$")
        with tarfile.open(self.folder / name) as tar:
            self.assertIn("./config.yaml", tar.getnames())
        self.assertIn(name, output)
        self.assertIn("restore sample", output)
        self.assertEqual([v for v in self.fake.verbs() if v in ("pause fac-sample-hermes", "unpause fac-sample-hermes")],
                         ["pause fac-sample-hermes", "unpause fac-sample-hermes"])
        run = next(a for a, _ in self.fake.calls if a[0] == "run")
        self.assertEqual(run[:9], ["run", "--rm", "--network", "none", "--user", "0", "-v", "fac-sample-data:/opt/data:ro", "--entrypoint"])
        self.assertLess(self.fake.verbs().index("pause fac-sample-hermes"), self.fake.verbs().index("run --rm"))
        self.assertLess(self.fake.verbs().index("run --rm"), self.fake.verbs().index("unpause fac-sample-hermes"))
        # tar fails: still resumed, and no partial file is left
        self.fake.calls.clear()
        self.fake.fail["run"] = (1, b"tar: /opt/data: Cannot open: I/O error")
        self.refused("tar fails", "backup", "sample", why="I/O error")
        self.assertEqual(self.fake.verbs().count("unpause fac-sample-hermes"), 1)
        self.assertEqual(self.files(), [name])
        # stopped agent: nothing to pause
        self.fake.fail, self.fake.have = {}, set()
        self.fake.calls.clear()
        self.assertEqual(cli("backup", "sample")[0], 0)
        self.assertFalse(any(v.startswith(("pause", "unpause")) for v in self.fake.verbs()))

    def test_a_backup_without_config_yaml_is_refused_and_leaves_nothing(self):
        self.fake.volumes.add("fac-sample-data")
        self.fake.tar = tar_bytes("./workspace/x")
        self.refused("no config.yaml", "backup", "sample", why="no config.yaml")
        self.assertEqual(self.files(), [])
        self.fake.tar = b"this is not a gzip file"
        self.refused("not an archive", "backup", "sample", why="not a readable")
        self.assertEqual(self.files(), [])
        self.fake.tar = tar_bytes("config.yaml")  # no leading ./ is fine
        self.assertEqual(cli("backup", "sample")[0], 0)

    def test_restore_refuses_while_running_unconfirmed_or_unsafe(self):
        good = self.archive("./config.yaml", "./workspace/note")
        self.fake.have = {"fac-sample-hermes"}
        self.refused("agent running", "restore", "sample", good, "--confirm", "sample", why="stop sample")
        self.fake.state["fac-sample-hermes"] = "paused"
        self.refused("agent paused", "restore", "sample", good, "--confirm", "sample", why="stop sample")
        self.fake.have = set()
        self.refused("wrong --confirm", "restore", "sample", good, "--confirm", "other", why="not confirmed")
        with mock.patch("builtins.input", return_value="nope"):
            self.refused("wrong typed id", "restore", "sample", good, why="not confirmed")
        for label, names in (("dotdot", ("./config.yaml", "../x")), ("nested dotdot", ("./config.yaml", "a/../../x")),
                             ("absolute", ("./config.yaml", "/etc/x")), ("windows drive", ("./config.yaml", "C:/x")),
                             ("no config.yaml", ("./workspace/x",))):
            self.refused(label, "restore", "sample", self.archive(*names), "--confirm", "sample", why="unsafe" if label != "no config.yaml" else "no config.yaml")
        self.refused("missing file", "restore", "sample", str(TEMP / "nope.tar.gz"), "--confirm", "sample", why="no such file")
        (TEMP / "junk.tar.gz").write_bytes(b"junk")
        self.refused("not an archive", "restore", "sample", str(TEMP / "junk.tar.gz"), "--confirm", "sample", why="not a readable")
        self.assertFalse(any(v.startswith(("run", "volume")) for v in self.fake.verbs()))  # nothing was wiped or even created

    def test_restore_refuses_dangerous_members_but_keeps_ordinary_links(self):
        def build(*members):
            path = TEMP / "special.tar.gz"
            with tarfile.open(path, "w:gz") as tar:
                for name, type_, mode, link in (("./config.yaml", tarfile.REGTYPE, 0o644, ""), *members):
                    info = tarfile.TarInfo(name)
                    info.type, info.mode, info.linkname = type_, mode, link
                    info.size = 1 if type_ == tarfile.REGTYPE else 0
                    tar.addfile(info, io.BytesIO(b"x") if info.size else None)
            return str(path)
        for label, member, why in (("char device", ("./d", tarfile.CHRTYPE, 0o644, ""), "device"),
                                   ("block device", ("./d", tarfile.BLKTYPE, 0o644, ""), "device"),
                                   ("fifo", ("./f", tarfile.FIFOTYPE, 0o644, ""), "fifo"),
                                   ("setuid", ("./s", tarfile.REGTYPE, 0o4755, ""), "setuid"),
                                   ("setgid", ("./s", tarfile.REGTYPE, 0o2755, ""), "setuid or setgid"),
                                   ("absolute symlink", ("./l", tarfile.SYMTYPE, 0o777, "/etc/passwd"), "absolute or '..'"),
                                   ("dotdot symlink", ("./l", tarfile.SYMTYPE, 0o777, "../../x"), "absolute or '..'"),
                                   ("absolute hardlink", ("./l", tarfile.LNKTYPE, 0o644, "/etc/shadow"), "absolute or '..'"),
                                   ("dotdot hardlink", ("./l", tarfile.LNKTYPE, 0o644, "a/../../x"), "absolute or '..'")):
            self.refused(label, "restore", "sample", build(member), "--confirm", "sample", why=why)
        self.assertFalse(any(v.startswith(("run", "volume")) for v in self.fake.verbs()))
        ok = build(("./a", tarfile.SYMTYPE, 0o777, "b"), ("./sub/h", tarfile.LNKTYPE, 0o644, "config.yaml"))  # ordinary relative links
        self.assertEqual(cli("restore", "sample", ok, "--confirm", "sample")[0], 0)

    def test_restore_wipes_and_unpacks_from_the_file(self):
        good = self.archive("./config.yaml", "./workspace/note")
        self.fake.have, self.fake.state = {"fac-sample-hermes", "fac-sample-gate"}, {"fac-sample-hermes": "exited", "fac-sample-gate": "exited"}
        code, output = cli("restore", "sample", good, "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn("start sample", output)
        self.assertEqual(self.fake.stdin_seen, Path(good).read_bytes())  # the file was streamed to docker
        verbs = self.fake.verbs()
        self.assertLess(verbs.index("volume create"), verbs.index("run --rm"))  # volume made first, in case it is gone
        run = next(a for a, _ in self.fake.calls if a[0] == "run")
        self.assertEqual(run[:9], ["run", "--rm", "-i", "--network", "none", "--user", "0", "-v", "fac-sample-data:/opt/data"])
        self.assertEqual(run[-1], "find /opt/data -mindepth 1 -delete && tar -C /opt/data -xzf -")
        self.fake.calls.clear()
        self.fake.fail["run"] = (1, b"tar: unexpected EOF")
        self.refused("restore fails halfway", "restore", "sample", good, "--confirm", "sample", why="half-written")
        self.assertEqual(Path(good).read_bytes(), self.fake.stdin_seen)  # the backup file is untouched


class Reply:
    def __init__(self, status, body):
        self.status, self.body = status, body

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Stands in for factory.OPENER: answers by path with (status, body), an int status (as HTTPError) or an exception."""

    def __init__(self, **answers):
        self.answers, self.requests = answers, []

    def open(self, request, timeout=None):
        self.requests.append((request.full_url, timeout))
        answer = self.answers[request.full_url.split("client-a.example", 1)[1]]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            raise urllib.error.HTTPError(request.full_url, answer, "x", {}, None)
        if answer[0] >= 400:  # an error page with a body
            raise urllib.error.HTTPError(request.full_url, answer[0], "x", {}, io.BytesIO(answer[1]))
        return Reply(*answer)


class Errors(Base):
    def test_docker_failures_say_the_next_step(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.fail["volume"] = (255, b"Cannot connect to the Docker daemon at ssh://my-server")
        self.refused("docker unreachable", "start", "sample", why="docker group")
        self.fake.fail = {"start": (125, b"Error: Bind for 127.0.0.1:3200 failed: port is already allocated")}
        self.refused("port clash", "start", "sample", why="factory.py list")
        self.fake.image = False
        self.fake.fail = {"build": (1, b"ERROR: failed to solve: process did not complete")}
        self.refused("gate image build fails", "start", "sample", why="build gate")
        self.assertIn("gate/ folder", cli("start", "sample")[1])
        self.fake.fail = {}
        os.environ.pop("SAMPLE_API_KEY")
        code, output = cli("start", "sample")
        self.assertIn(".env", output)  # the missing-key message names the file
        self.refused("missing key", "start", "sample", why="set SAMPLE_API_KEY")

    def test_local_docker_is_this_pc_and_says_to_start_docker_desktop(self):
        os.environ["FACTORY_DOCKER_HOST"] = "ssh://my-server"
        self.assertEqual(factory.docker_host(), "ssh://my-server")
        os.environ["FACTORY_DOCKER_HOST"] = "local"
        self.assertIsNone(factory.docker_host())
        with mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=0, stdout=b"", stderr=b"")) as run:
            REAL_DOCKER(["ps"])
        self.assertNotEqual(run.call_args.kwargs["env"].get("DOCKER_HOST"), "local")
        with factory.gateway_tunnel() as base:  # no SSH: Docker Desktop publishes the port here
            self.assertEqual(base, "http://127.0.0.1:3290")
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.fail["volume"] = (1, b"failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine")
        self.refused("Docker Desktop not running", "start", "sample", why="start Docker Desktop")

    def test_docker_command_missing(self):
        with mock.patch.object(subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(factory.Refused) as caught:
                REAL_DOCKER(["ps"])
        print(f"  refused, no docker CLI: {caught.exception}"[:110])
        self.assertIn("Docker CLI", str(caught.exception))

    def test_unreadable_env_file_is_refused_politely(self):
        os.environ.pop("SAMPLE_API_KEY")
        (TEMP / ".env").write_bytes("SAMPLE_API_KEY=x\n".encode("utf-16"))
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.refused(".env saved as UTF-16", "start", "sample", why="UTF-8")


class Doctor(Base):
    def setUp(self):
        super().setUp()
        os.environ["FACTORY_DOCKER_HOST"] = "ssh://my-server"

    def fails(self, label, why):
        code, output = cli("doctor")
        self.assertEqual(code, 1, output)
        self.assertIn(why, output)
        self.assertNotIn(SECRET, output)
        print(f"  FAIL reported, {label}: {next(l for l in output.splitlines() if l.startswith('FAIL'))[:100]}")

    def test_all_good(self):
        code, output = cli("doctor")
        self.assertEqual(code, 0, output)
        self.assertNotIn("FAIL", output)
        self.assertIn("all checks passed", output)
        self.assertNotIn(SECRET, output)
        self.assertIn("client sample: SAMPLE_API_KEY is in .env or the environment", output)

    def test_missing_contact_is_a_warning_not_a_failure(self):
        code, output = cli("doctor")
        self.assertEqual(code, 0, output)
        warn = next(l for l in output.splitlines() if l.startswith("WARN"))
        print(f"  warned: {warn[:100]}")
        self.assertIn("client sample: no settings.contact", warn)
        self.assertIn("contact:", warn)
        self.assertIn("1 warning(s)", output)
        write_client(settings={"tone": "x", "contact": "help@agency.example"})
        code, output = cli("doctor")
        self.assertEqual(code, 0, output)
        self.assertNotIn("WARN", output)

    def test_each_problem_names_its_next_step(self):
        (TEMP / ".env").write_bytes("A=b\n".encode("utf-16"))
        self.fails(".env saved as UTF-16", "re-save it as UTF-8")
        (TEMP / ".env").unlink()
        os.environ.pop("FACTORY_DOCKER_HOST")
        self.fails("no docker host", "FACTORY_DOCKER_HOST=ssh://<host>")
        os.environ["FACTORY_DOCKER_HOST"] = "ssh://my-server"
        self.fake.fail["version"] = (1, b"Cannot connect")
        self.fails("docker unreachable", "check `ssh my-server` logs in without a password and your user is in the docker group")
        self.fake.fail = {}
        shutil.rmtree(TEMP / "gate")
        self.fails("no gate/ folder", "gate/ folder is missing")
        (TEMP / "gate").mkdir()
        (TEMP / "gate/Dockerfile").write_text("FROM scratch\n")
        os.environ.pop("SAMPLE_API_KEY")
        self.fails("key missing", "add SAMPLE_API_KEY=<value>")
        os.environ["SAMPLE_API_KEY"] = SECRET
        write_client(hermes_version="0.1.0")
        self.fails("invalid client.yml", "hermes_version: breaks rule enum")
        write_client()
        (TEMP / "clients/twin").mkdir()
        (TEMP / "clients/twin/client.yml").write_text("ai: {key_ref: SAMPLE_API_KEY}\n")
        self.fails("two clients, one key_ref", "also uses SAMPLE_API_KEY")


class Listing(Base):
    def test_empty_state_and_table(self):
        shutil.rmtree(TEMP / "clients")
        for command in ("list", "status"):
            code, output = cli(command)
            self.assertEqual(code, 0, output)
            self.assertIn("new-client <id> --app librechat --preset general-assistant --name '<company>'", output)
            self.assertIn("SETUP.md", output)
        print(f"  empty state: {output.strip()[:100]}")
        write_client()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        code, output = cli("list")
        self.assertEqual(code, 0, output)
        header, row = output.splitlines()
        self.assertEqual(header.split(), ["id", "state", "port", "url", "auth"])
        self.assertEqual(row.split(), ["sample", "running", "3200", "https://client-a.example", "dev"])
        self.assertEqual(row.index("running"), header.index("state"))  # aligned
        self.assertEqual(cli("status"), (code, output))  # status without an id is list
        self.assertEqual(cli("status", "sample"), (0, "sample  running  127.0.0.1:3200\n"))

    def test_trouble_is_shown_and_docker_unreachable_is_refused(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        (TEMP / "clients/broken").mkdir()
        (TEMP / "clients/broken/client.yml").write_text("id: [\n")
        code, output = cli("list")
        print(f"  list with a broken client: {output.strip().splitlines()[-1][:100]}")
        self.assertEqual(code, 1)
        self.assertIn("broken  invalid client.yml", output)
        self.assertIn("sample  stopped", output)
        self.fake.fail["ps"] = (1, b"error during connect: ssh: connect to host my-server port 22: Connection refused")
        self.refused("docker unreachable", "list", why="docker group")
        self.refused("docker unreachable, one client", "status", "sample", why="docker group")  # not shown as "stopped"

    def clients(self, *ids):
        for client_id in ids:
            path = TEMP / "clients" / client_id / "client.yml"
            path.parent.mkdir(parents=True)
            path.write_text(yaml.safe_dump(GOOD | {"id": client_id}), encoding="utf-8")

    def test_ids_that_prefix_each_other_do_not_mix_up(self):
        self.clients("a", "a-b")
        self.fake.have = {"fac-a-gate", "fac-a-hermes", "fac-a-b-gate"}  # a runs; a-b has only its gate
        self.assertEqual(cli("status", "a"), (0, "a  running\n"))
        code, output = cli("status", "a-b")
        self.assertEqual((code, output), (1, "a-b  unhealthy: hermes is not running\n"))
        self.fake.have = {"fac-a-b-gate", "fac-a-b-hermes"}  # only a-b runs: a must not borrow its containers
        self.assertEqual(cli("status", "a"), (0, "a  stopped\n"))
        self.assertEqual(cli("status", "a-b"), (0, "a-b  running\n"))
        self.fake.exec_out = b"200 401 503"
        self.assertIn("starting", cli("status", "a-b")[1])
        ps = [a for a, _ in self.fake.calls if a[0] == "ps"]
        self.assertEqual(ps[0][ps[0].index("--filter") + 1], "name=^fac-a-")
        self.assertEqual(ps[0][-2:], ["--format", "{{.Names}}\t{{.State}}"])

    def test_list_asks_docker_once_and_probes_only_running_clients(self):
        self.clients("a", "a-b", "c", "d")
        self.fake.have = {"fac-a-gate", "fac-a-hermes", "fac-c-gate", "fac-c-hermes", "fac-a-b-gate", "fac-d-hermes"}
        self.fake.state["fac-d-hermes"] = "exited"
        code, output = cli("list")
        self.assertEqual(code, 1, output)
        rows = {line.split()[0]: line.split()[1] for line in output.splitlines()[1:5]}
        self.assertEqual(rows, {"a": "running", "a-b": "unhealthy", "c": "running", "d": "stopped"})
        self.assertIn("a-b: unhealthy: hermes is not running", output)
        self.assertEqual(sorted(self.fake.verbs()), ["exec fac-a-gate", "exec fac-c-gate", "ps -a"])  # one ps; one exec per client with both running


class Logs(Base):
    def test_logs_for_gate_hermes_or_both(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        self.fake.calls.clear()
        code, output = cli("logs", "sample")
        self.assertEqual(code, 0, output)
        self.assertEqual([a for a, _ in self.fake.calls], [["logs", "--tail", "100", "fac-sample-gate"], ["logs", "--tail", "100", "fac-sample-hermes"]])
        self.assertEqual(output, "===== fac-sample-gate =====\nlog of fac-sample-gate\n===== fac-sample-hermes =====\nlog of fac-sample-hermes\n")
        self.fake.calls.clear()
        self.assertEqual(cli("logs", "sample", "--tail", "5", "--hermes"), (0, "log of fac-sample-hermes\n"))
        self.assertEqual(self.fake.calls[0][0], ["logs", "--tail", "5", "fac-sample-hermes"])
        self.assertEqual(cli("logs", "sample", "--gate"), (0, "log of fac-sample-gate\n"))

    def test_refusals(self):
        self.refused("unknown id", "logs", "nope", why="no such file")
        self.refused("path in id", "logs", "../sample", why="client id must match")
        self.refused("tail of zero", "logs", "sample", "--tail", "0", why="--tail")
        self.refused("not started", "logs", "sample", why="start sample")
        self.fake.fail["logs"] = (255, b"Cannot connect to the Docker daemon")
        self.refused("docker unreachable", "logs", "sample", why="docker group")


class Allow(Base):
    def text(self):
        return (TEMP / "clients/sample/client.yml").read_text(encoding="utf-8")

    def running(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        self.fake.calls.clear()

    def pushed(self):
        return json.loads(self.fake.files["/tmp/factory-allow.json"])

    def test_add_and_remove_without_a_restart(self):
        self.running()
        want = json.loads(json.dumps(GOOD))
        code, output = cli("allow", "sample", "add", "New.Person@Example.com")
        self.assertEqual(code, 0, output)
        want["auth"]["allowed_emails"].append("new.person@example.com")
        self.assertEqual(yaml.safe_load(self.text()), want)  # lower-cased, the rest untouched
        self.assertIn("added new.person@example.com", output)
        self.assertIn("Nobody was signed out", output)
        verbs = self.fake.verbs()
        self.assertTrue(all(v not in ("stop", "rm -fv", "create") and not v.startswith(("stop", "create", "start")) for v in verbs), verbs)
        self.assertIn(["cp", str(self.client / "allow.json"), "fac-sample-gate:/tmp/factory-allow.json"], [a for a, _ in self.fake.calls])
        self.assertEqual(self.pushed(), {"allowed_emails": ["owner@example.com", "new.person@example.com"], "allowed_domains": []})
        self.assertEqual(json.loads((self.client / "allow.json").read_text(encoding="utf-8")), self.pushed())
        code, output = cli("allow", "sample", "add", "Example.ORG")  # no @: a domain
        self.assertEqual(code, 0, output)
        want["auth"]["allowed_domains"] = ["example.org"]
        self.assertEqual(yaml.safe_load(self.text()), want)
        self.assertEqual(cli("allow", "sample", "remove", "owner@example.com")[0], 0)
        self.assertEqual(cli("allow", "sample", "remove", "new.person@example.com")[0], 0)  # emails gone, domain remains
        self.assertNotIn("allowed_emails", yaml.safe_load(self.text())["auth"])
        self.assertEqual(self.pushed(), {"allowed_emails": [], "allowed_domains": ["example.org"]})
        self.assertIn("now allowed: boss@example.com, example.org", cli("allow", "sample", "add", "boss@example.com")[1])

    def test_several_values_in_one_call(self):
        self.running()
        code, output = cli("allow", "sample", "add", "a@example.com", "B@Example.com", "example.org", "a@example.com")  # repeat is ignored
        self.assertEqual(code, 0, output)
        self.assertIn("added a@example.com, b@example.com, example.org; now allowed: owner@example.com, a@example.com, b@example.com, example.org", output)
        self.assertEqual(self.pushed(), {"allowed_emails": ["owner@example.com", "a@example.com", "b@example.com"], "allowed_domains": ["example.org"]})
        self.assertEqual(cli("allow", "sample", "remove", "a@example.com", "b@example.com")[0], 0)
        self.assertEqual(self.pushed()["allowed_emails"], ["owner@example.com"])
        self.refused("one bad value in a batch", "allow", "sample", "add", "fine@example.com", "*.example.com", why="not a valid domain")
        self.refused("one duplicate in a batch", "allow", "sample", "add", "fine@example.com", "owner@example.com", why="already in")
        self.refused("removing everything in a batch", "allow", "sample", "remove", "owner@example.com", "example.org", why="lock everyone out")
        self.refused("removing one that is not there, in a batch", "allow", "sample", "remove", "example.org", "ghost@example.com", why="not in allowed_emails")
        self.assertEqual(cli("allow", "sample", "remove", "owner@example.com")[0], 0)  # the domain remains
        self.refused("removing all that is left", "allow", "sample", "remove", "example.org", why="lock everyone out")
        self.assertNotIn("fine@example.com", self.text())  # nothing from the refused batches was written
        self.assertNotIn("fine@example.com", json.dumps(self.pushed()))

    def test_gate_not_running_or_started_before_live_lists(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        code, output = cli("allow", "sample", "add", "new@example.com")  # never started
        self.assertEqual(code, 0, output)
        self.assertIn("is not running", output)
        self.assertIn("uv run factory.py start sample", output)
        self.assertNotIn("Nobody was signed out", output)
        self.assertIn("new@example.com", self.text())
        self.assertNotIn("cp", [a[0] for a, _ in self.fake.calls])
        self.assertEqual(cli("start", "sample")[0], 0)  # the list it starts with includes the change
        self.assertIn("new@example.com", self.pushed()["allowed_emails"])
        self.fake.created["fac-sample-gate"] = ["create", "--name", "fac-sample-gate", "-e", 'GATE_CONFIG={"hostname":"x"}']  # an older factory's gate
        code, output = cli("allow", "sample", "remove", "new@example.com")
        print(f"  not applied, old gate: {output.strip().splitlines()[-1][:100]}")
        self.assertEqual(code, 1)
        self.assertIn("NOT APPLIED YET", output)
        self.assertIn("restart sample", output)

    def test_unreachable_docker_is_not_reported_as_stopped(self):
        self.running()
        self.assertEqual(factory.gate_state("sample"), "live")
        self.fake.have.discard("fac-sample-gate")
        self.assertEqual(factory.gate_state("sample"), "stopped")  # docker says: no such object
        self.fake.have.add("fac-sample-gate")
        self.fake.fail["inspect"] = (255, b"error during connect: ssh: connect to host my-server port 22: Connection refused")
        with self.assertRaises(factory.Refused) as caught:
            factory.gate_state("sample")
        self.assertIn("docker group", str(caught.exception))
        code, output = cli("allow", "sample", "add", "new@example.com")
        print(f"  refused, docker unreachable: {output.strip().splitlines()[-1][:100]}")
        self.assertEqual(code, 2, output)
        self.assertNotIn("nothing to update", output)
        self.assertIn("saved in client.yml but NOT applied to the live gate", output)
        self.assertIn("uv run factory.py restart sample", output)
        self.assertIn("new@example.com", self.text())
        self.assertEqual(cli("allow", "sample", "remove", "new@example.com")[0], 2)

    def test_hand_edited_generated_files_do_not_block_allow(self):
        self.running()
        (self.client / "SOUL.md").write_text("edited by hand", encoding="utf-8")
        code, output = cli("allow", "sample", "add", "new@example.com")
        self.assertEqual(code, 0, output)
        self.assertIn("Nobody was signed out", output)
        self.assertEqual(self.pushed()["allowed_emails"], ["owner@example.com", "new@example.com"])
        self.assertEqual(cli("allow", "sample", "remove", "new@example.com")[0], 0)
        self.assertEqual((self.client / "SOUL.md").read_text(encoding="utf-8"), "edited by hand")  # not regenerated

    def test_client_yml_is_written_atomically_with_lf(self):
        self.running()
        self.assertEqual(cli("allow", "sample", "add", "new@example.com")[0], 0)
        self.assertNotIn(b"\r", (TEMP / "clients/sample/client.yml").read_bytes())
        self.assertEqual([p.name for p in (TEMP / "clients/sample").iterdir()], ["client.yml"])
        before = self.text()
        with mock.patch.object(factory.os, "replace", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                cli("allow", "sample", "add", "other@example.com")
        self.assertEqual(self.text(), before)  # old file intact
        self.assertEqual([p.name for p in (TEMP / "clients/sample").iterdir()], ["client.yml"])  # no temp file left

    def test_vendor_reminders(self):
        self.running()
        output = cli("allow", "sample", "add", "x@example.com", "example.org")[1]
        self.assertNotIn("Also", output)  # dev: nothing to do elsewhere
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY_SAMPLE"})
        os.environ["CLERK_SECRET_KEY_SAMPLE"] = CLERK_SECRET
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        output = cli("allow", "sample", "add", "y@example.com", "example.net")[1]
        self.assertIn("Also add y@example.com in the Clerk dashboard allowlist (Configure -> Restrictions) if you restricted sign-ups (SETUP.md D.5)", output)
        self.assertIn("Also add example.net in the Clerk dashboard allowlist", output)
        self.assertIn("Also remove y@example.com in the Clerk", cli("allow", "sample", "remove", "y@example.com")[1])
        write_client(auth__provider="cloudflare-access", auth__cloudflare={"team_domain": "https://t.cloudflareaccess.com", "aud": "x"})
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        output = cli("allow", "sample", "add", "z@example.com")[1]
        print("  access reminder:", output.strip().splitlines()[-1][:100].encode("ascii", "replace").decode())
        self.assertIn("Also add z@example.com in the Access application's policy (Zero Trust -> Access -> Applications)", output)
        self.assertNotIn("Clerk", output)

    def test_refusals_change_nothing(self):
        before = self.text()
        for label, args, why in (
                ("duplicate", ("add", "OWNER@example.com"), "already in allowed_emails"),
                ("not in the list", ("remove", "other@example.com"), "not in allowed_emails"),
                ("domain not in the list", ("remove", "example.com"), "not in allowed_domains"),
                ("last entry", ("remove", "owner@example.com"), "lock everyone out"),
                ("wildcard domain", ("add", "*.example.com"), "not a valid domain"),
                ("email without a domain", ("add", "bob@"), "not a valid email"),
                ("pasted key", ("add", "sk-test key"), "not a valid domain"),
                ("no value", ("add",), "usage: allow"),
                ("unknown action", ("flip", "a@example.com"), None)):
            with self.subTest(label):
                if why is None:
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        cli("allow", "sample", *args)
                    print(f"  refused, {label}: argparse rejects it")
                else:
                    self.refused(label, "allow", "sample", *args, why=why)
        self.refused("unknown client", "allow", "nope", "add", "a@example.com", why="no such file")
        self.assertEqual((self.text(), self.fake.calls), (before, []))  # nothing written, nothing reached docker

    def test_failed_push_says_the_file_is_already_changed(self):
        self.running()
        self.fake.fail["cp"] = (255, b"Cannot connect to the Docker daemon")
        self.refused("copy into the gate fails", "allow", "sample", "add", "new@example.com", why="saved in client.yml but NOT applied")
        self.assertIn("new@example.com", self.text())


class Lockdown(Base):
    """settings.lockdown, features, custom: schema, rendering, the managed volume, the gate flag."""

    def setUp(self):
        super().setUp()
        self.good = json.loads(json.dumps(GOOD))

    def put(self, **top):
        cfg = {**self.good, **top}
        (TEMP / "clients/sample/client.yml").write_text(yaml.safe_dump(cfg), encoding="utf-8")

    def test_schema_refuses_wrong_input_without_echoing_it(self):
        long_value, secret_like = "x" * 301, "sk-live-DoNotPrintThis"
        for label, top, why in (
                ("unknown feature name", {"features": {"teleport": False}}, "features: unknown keys"),
                ("feature not a boolean", {"features": {"terminal": "no"}}, "features.terminal"),
                ("lockdown not a boolean", {"settings": {**self.good["settings"], "lockdown": "yes"}}, "settings.lockdown"),
                ("custom key with capitals", {"custom": {"company": {"Plan": "x"}}}, "custom.company"),
                ("custom key starting with a digit", {"custom": {"company": {"1plan": "x"}}}, "custom.company"),
                ("custom key 42 characters", {"custom": {"company": {"a" * 42: "x"}}}, "custom.company"),
                ("custom value with a newline", {"custom": {"company": {"plan": f"a\nb {secret_like}"}}}, "custom.company.plan"),
                ("custom value over 300 characters", {"custom": {"company": {"plan": long_value}}}, "custom.company.plan"),
                ("custom value not a string", {"custom": {"company": {"plan": 5}}}, "custom.company.plan"),
                ("unknown custom section", {"custom": {"team": {"plan": "x"}}}, "custom: unknown keys"),
                ("person who is not an email", {"custom": {"people": {"bob": {"role": "x"}}}}, "custom.people"),
                ("person not on the allow-list", {"custom": {"people": {"stranger@evil.example": {"role": "x"}}}}, "not on the allow-list"),
                ("person's key with a space", {"custom": {"people": {"owner@example.com": {"my role": "x"}}}}, "custom.people")):
            with self.subTest(label):
                self.put(**top)
                code, output = cli("generate", "sample", "--dry-run")
                self.assertEqual(code, 2, output)
                self.assertIn(why, output)
                self.assertNotIn(secret_like, output)
                self.assertNotIn(long_value, output)
                print(f"  refused, {label}: {output.strip().splitlines()[0][:90]}")
        self.put(custom={"people": {"owner@example.com": {"role": "boss"}}}, features={"terminal": True})  # control: a good one passes
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)
        self.good["auth"]["allowed_domains"] = ["example.org"]  # a person matched by a domain entry is on the allow-list
        self.put(custom={"people": {"kim@example.org": {"role": "x"}}})
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)

    def test_features_become_disabled_toolsets_and_custom_goes_into_soul(self):
        self.put(features={"terminal": False, "web": False, "memory": True},
                 custom={"company": {"currency": "GBP", "plan": "Pro; seats=5"}, "people": {"owner@example.com": {"role": "boss", "region": "UK North"}}})
        code, output = cli("generate", "sample")
        self.assertEqual(code, 0, output)
        config = yaml.safe_load((self.client / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(config["agent"], {"disabled_toolsets": ["terminal", "web", "search"]})  # off ones only; "search" is web_search alone
        soul = (self.client / "SOUL.md").read_text(encoding="utf-8")
        self.assertIn("Tone: Plain, friendly and brief.\n", soul)
        self.assertIn("## Company settings\n\ncurrency: GBP\nplan: Pro; seats=5\n", soul)
        self.assertIn("## People", soul)
        self.assertIn("shares this one account, so you cannot know which person is typing unless they tell you", soul)
        self.assertIn("owner@example.com: region=UK North; role=boss\n", soul)
        self.assertFalse((self.client / factory.MANAGED_FILE).exists())  # lockdown off: no managed file
        self.put()  # nothing set: today's files exactly
        cli("generate", "sample", "--force")
        self.assertNotIn("agent", yaml.safe_load((self.client / "config.yaml").read_text(encoding="utf-8")))
        self.assertEqual((self.client / "SOUL.md").read_text(encoding="utf-8"), "# Client instructions\n\nTone: Plain, friendly and brief.\n")

    def test_lockdown_start_makes_a_read_only_managed_volume_and_tells_the_gate(self):
        self.put(settings={**self.good["settings"], "lockdown": True}, features={"terminal": False})
        self.assertEqual(cli("generate", "sample")[0], 0)
        managed = (self.client / factory.MANAGED_FILE).read_text(encoding="utf-8")
        self.assertEqual(yaml.safe_load(managed), yaml.safe_load((self.client / "config.yaml").read_text(encoding="utf-8")))
        self.assertEqual(yaml.safe_load(managed)["agent"], {"disabled_toolsets": ["terminal"]})
        self.assertNotIn(SECRET, managed)
        self.assertEqual(cli("start", "sample")[0], 0)
        calls = [a for a, _ in self.fake.calls]
        self.assertIn(["volume", "create", "fac-sample-managed"], calls)
        fill = next(a for a, _ in self.fake.calls if a[0] == "run" and "fac-sample-managed:/etc/hermes" in a)
        self.assertEqual(fill[fill.index("--network") + 1], "none")
        self.assertEqual(fill[fill.index("--user") + 1], "0")
        self.assertEqual(next(i for a, i in self.fake.inputs if a == fill).decode(), managed)
        hermes = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-hermes" in a)
        self.assertIn("fac-sample-managed:/etc/hermes:ro", hermes)
        self.assertEqual(hermes[hermes.index("HERMES_MANAGED=true") - 1], "-e")
        self.assertLess(calls.index(fill), calls.index(hermes))
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertIs(json.loads(next(x for x in gate if x.startswith("GATE_CONFIG="))[len("GATE_CONFIG="):])["lockdown"], True)
        # the file must be there and current before start: a stale managed file is refused like any generated file
        (self.client / factory.MANAGED_FILE).write_text(managed + "# edited\n", encoding="utf-8")
        self.refused("managed file edited by hand", "start", "sample", why="run `factory.py generate sample` first")
        # lockdown off again: no managed mount, no gate flag, and the old volume is dropped
        self.put()
        self.assertEqual(cli("generate", "sample", "--force")[0], 0)
        self.assertFalse((self.client / factory.MANAGED_FILE).exists())
        self.fake.calls.clear()
        self.assertEqual(cli("start", "sample")[0], 0)
        self.assertIn(["volume", "rm", "fac-sample-managed"], [a for a, _ in self.fake.calls])
        hermes = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-hermes" in a)
        self.assertNotIn("HERMES_MANAGED=true", hermes)
        self.assertFalse([x for x in hermes if "/etc/hermes" in x])
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertNotIn("lockdown", next(x for x in gate if x.startswith("GATE_CONFIG=")))

    def test_new_client_locks_down_unless_told_not_to(self):
        base = ("new-client", "acme", "--name", "Acme", "--hostname", "acme.example", "--auth", "dev", "--connector", "deepseek", "--model", "m",
                "--key-ref", "OTHER_API_KEY", "--allow-email", "a@example.com", "--contact", "h@example.com")
        os.environ["OTHER_API_KEY"] = SECRET
        self.addCleanup(os.environ.pop, "OTHER_API_KEY", None)
        self.assertEqual(cli(*base)[0], 0)
        self.assertIs(yaml.safe_load((TEMP / "clients/acme/client.yml").read_text(encoding="utf-8"))["settings"]["lockdown"], True)
        self.assertTrue((TEMP / "data/clients/acme" / factory.MANAGED_FILE).is_file())
        self.assertEqual(cli("remove-client", "acme", "--confirm", "acme")[0], 0)
        self.assertEqual(cli(*base[:1], "acme2", *base[2:], "--no-lockdown")[0], 0)
        self.assertNotIn("lockdown", yaml.safe_load((TEMP / "clients/acme2/client.yml").read_text(encoding="utf-8"))["settings"])
        self.assertEqual(yaml.safe_load((TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"))["settings"].get("lockdown"), None)  # old clients unchanged

    def test_drift_sees_a_changed_toolset_list(self):
        self.put(features={"terminal": False})
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        live = yaml.safe_load((self.client / "applied/config.yaml").read_text(encoding="utf-8"))
        self.fake.files["/opt/data/config.yaml"] = yaml.safe_dump(live).encode()
        self.assertEqual(cli("drift", "sample"), (0, "no drift\n"))
        live["agent"]["disabled_toolsets"] = []  # someone switched the terminal back on inside the agent
        self.fake.files["/opt/data/config.yaml"] = yaml.safe_dump(live).encode()
        self.assertEqual(cli("drift", "sample"), (1, "changed: config.yaml: agent.disabled_toolsets changed\n"))

    def test_allow_remove_keeps_people_with_settings_loadable(self):
        self.good["auth"]["allowed_emails"] = ["owner@example.com", "kim@example.com"]
        self.put(custom={"people": {"kim@example.com": {"role": "x"}}})
        before = (TEMP / "clients/sample/client.yml").read_text(encoding="utf-8")
        self.refused("removing a person who has custom settings", "allow", "sample", "remove", "kim@example.com", why="has custom settings")
        self.assertEqual((TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"), before)
        self.assertEqual(cli("allow", "sample", "remove", "owner@example.com")[0], 0)  # someone else may go


class Bulk(Base):
    """allow --file / --invite (invites.invite is replaced: no network)."""

    def setUp(self):
        super().setUp()
        self.calls = []

        def fake_invite(secret, emails, redirect_url, api_url=invites.API):
            self.calls.append((secret, list(emails), redirect_url))
            return [(e, "already invited or member" if e.startswith("dup") else "failed: boom" if e.startswith("bad") else "invited") for e in emails]
        patcher = mock.patch.object(invites, "invite", fake_invite)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.list = TEMP / "people.csv"

    def clerk(self):
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY_SAMPLE"})
        os.environ["CLERK_SECRET_KEY_SAMPLE"] = CLERK_SECRET

    def emails(self):
        return yaml.safe_load((TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"))["auth"]["allowed_emails"]

    def test_file_adds_everyone_skips_duplicates_and_reports_each(self):
        self.list.write_text("name,Email\nAnn,Ann@Example.com\nBob,bob@example.com\nOwner,owner@example.com\nAnn again,ann@example.com\n", encoding="utf-8")
        code, output = cli("allow", "sample", "add", "--file", str(self.list))
        self.assertEqual(code, 0, output)
        self.assertEqual(self.emails(), ["owner@example.com", "ann@example.com", "bob@example.com"])
        self.assertIn("1 address(es) already allowed", output)
        self.assertEqual(self.calls, [])  # no --invite: nothing sent
        code, output = cli("allow", "sample", "add", "--file", str(self.list))  # again: nothing new, nothing written, no error
        self.assertEqual(code, 0, output)
        self.assertIn("3 address(es) already allowed", output)

    def test_bad_lines_refuse_everything_unless_skip_bad(self):
        self.list.write_text("ann@example.com\nnot-an-email\nbob@example.com\ncarl@@example.com\n", encoding="utf-8")
        before = (TEMP / "clients/sample/client.yml").read_text(encoding="utf-8")
        code, output = cli("allow", "sample", "add", "--file", str(self.list))
        self.assertEqual(code, 2, output)
        self.assertIn("line 2: 'not-an-email' is not an email address", output)
        self.assertIn("line 4:", output)
        self.assertIn("nothing changed", output)
        self.assertEqual((TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"), before)
        code, output = cli("allow", "sample", "add", "--file", str(self.list), "--skip-bad")
        self.assertEqual(code, 0, output)
        self.assertIn("skipped, line 2", output)
        self.assertEqual(self.emails(), ["owner@example.com", "ann@example.com", "bob@example.com"])

    def test_wrong_use_is_refused_before_anything_changes(self):
        before = (TEMP / "clients/sample/client.yml").read_text(encoding="utf-8")
        self.list.write_text("ann@example.com\n", encoding="utf-8")
        empty = TEMP / "empty.csv"
        empty.write_text("  \n\n", encoding="utf-8")
        for label, args, why in (
                ("missing file", ("add", "--file", str(TEMP / "nope.csv")), "no such file"),
                ("file with no emails", ("add", "--file", str(empty)), "no email addresses found"),
                ("file with remove", ("remove", "--file", str(self.list)), "go with `add` only"),
                ("invite with remove", ("remove", "owner@example.com", "--invite"), "go with `add` only"),
                ("invite for a dev client", ("add", "--file", str(self.list), "--invite"), "--invite is for clients that sign in with Clerk"),
                ("skip-bad without a file", ("add", "a@example.com", "--skip-bad"), "--skip-bad goes with --file"),
                ("nothing to add", ("add",), "usage: allow")):
            with self.subTest(label):
                self.refused(label, "allow", "sample", *args, why=why)
        self.assertEqual((TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"), before)
        self.assertEqual(self.calls, [])
        self.clerk()
        os.environ.pop("CLERK_SECRET_KEY_SAMPLE")
        self.refused("invite without the Clerk secret", "allow", "sample", "add", "--file", str(self.list), "--invite", why="CLERK_SECRET_KEY_SAMPLE")
        os.environ["CLERK_SECRET_KEY_SAMPLE"] = "sk_live_NotADevKey"
        self.refused("invite with a live Clerk key", "allow", "sample", "add", "--file", str(self.list), "--invite", why="development key")
        self.assertNotIn("sk_live_NotADevKey", (TEMP / "clients/sample/client.yml").read_text(encoding="utf-8"))
        self.assertEqual(self.emails(), ["owner@example.com"])
        self.assertEqual(self.calls, [])

    def test_invite_sends_per_email_and_prints_each_outcome_without_the_key(self):
        self.clerk()
        self.list.write_text("ann@example.com\ndup@example.com\nbad@example.com\nowner@example.com\n", encoding="utf-8")
        code, output = cli("allow", "sample", "add", "carl@example.com", "example.org", "--file", str(self.list), "--invite")
        self.assertEqual(code, 1, output)  # one invitation failed
        self.assertEqual(self.calls, [(CLERK_SECRET, ["carl@example.com", "ann@example.com", "dup@example.com", "bad@example.com", "owner@example.com"],
                                       "https://client-a.example/__gate/sign-in")])  # the domain is not invited; an already-allowed email is
        for line in ("ann@example.com: invited", "dup@example.com: already invited or member", "bad@example.com: failed: boom"):
            self.assertIn(line, output)
        self.assertNotIn(CLERK_SECRET, output)
        self.assertEqual(self.emails(), ["owner@example.com", "carl@example.com", "ann@example.com", "dup@example.com", "bad@example.com"])
        self.assertNotIn("Also add carl@example.com", output)  # invited people need no Clerk allowlist reminder ...
        self.assertIn("Also add example.org in the Clerk dashboard allowlist", output)  # ... a domain still does

    def test_invite_errors_are_refused_not_crashes(self):
        self.clerk()
        with mock.patch.object(invites, "invite", side_effect=ValueError("Clerk secret key must be a development key")):
            self.refused("invites.invite refuses the key", "allow", "sample", "add", "a@example.com", "--invite", why="invitations not sent")
        self.assertIn("a@example.com", self.emails())  # the allow-list change was already saved: the message says what was sent
        code, output = cli("allow", "sample", "add", "example.net", "--invite")
        self.assertEqual(code, 0, output)
        self.assertIn("no email addresses to invite", output)


class Welcome(Base):
    def test_note_for_each_login_type(self):
        write_client(auth__provider="clerk", auth__clerk={"publishable_key": "pk_test_abc", "secret_key_ref": "CLERK_SECRET_KEY_SAMPLE"})
        code, output = cli("welcome", "sample")
        self.assertEqual(code, 0, output)
        for text in ("Sample Client", "https://client-a.example", "the account you were invited with", "https://client-a.example/__gate/sign-out",
                     "Everyone on your team shares one assistant", "see each other's chats", "contact your account manager"):
            self.assertIn(text, output)
        self.assertEqual(self.fake.calls, [])  # no docker, no network
        write_client(auth__provider="cloudflare-access", auth__cloudflare={"team_domain": "https://t.cloudflareaccess.com", "aud": "x"},
                     settings={"tone": "x", "contact": "help@agency.example"})
        output = cli("welcome", "sample")[1]
        print("  welcome:", output.strip().splitlines()[0][:100])
        for text in ("follow the sign-in screen", "https://client-a.example/cdn-cgi/access/logout", "contact help@agency.example"):
            self.assertIn(text.lower(), output.lower())
        self.assertNotIn("__gate", output)
        self.assertNotIn("Cloudflare", output)  # no jargon for staff

    def test_refusals(self):
        self.refused("dev login", "welcome", "sample", why="testing only")
        self.refused("unknown client", "welcome", "nope", why="no such file")
        self.refused("path in id", "welcome", "../sample", why="client id must match")


class Check(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)
        factory.port_for(TEMP, "sample")
        self.opener = FakeOpener()
        patcher = mock.patch.object(factory, "OPENER", self.opener)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_check(self, label, expect_code, why, **answers):
        self.opener.answers, self.opener.requests = answers, []
        code, output = cli("check", "sample")
        self.assertEqual(code, expect_code, output)
        self.assertIn(why, output)
        self.assertTrue(all(t == 10 for _, t in self.opener.requests))
        print(f"  {label}: {output.strip().splitlines()[-1][:100]}")
        return output

    def test_healthy_gate_refusing_strangers(self):
        health = {"/__gate/health": (200, b"ok")}
        for answer in (401, 403, 302):
            self.run_check(f"stranger gets {answer}", 0, f"refused ({answer})", **health, **{"/": answer})
        self.assertEqual([u for u, _ in self.opener.requests], ["https://client-a.example/__gate/health", "https://client-a.example/"])

    def test_each_failure_has_its_own_hint(self):
        health, root = "/__gate/health", "/"
        self.run_check("open gate", 1, "gate is open or bypassed", **{health: (200, b"ok"), root: (200, b"<html>")})
        self.run_check("health is not the gate", 1, "something else answers", **{health: (200, b"<html>"), root: 401})
        self.run_check("DNS", 1, "DNS: client-a.example does not resolve", **{health: urllib.error.URLError(socket.gaierror(11001, "x")), root: 401})
        self.run_check("TLS", 1, "TLS:", **{health: urllib.error.URLError(ssl.SSLCertVerificationError()), root: 401})
        self.run_check("refused", 1, "connection refused", **{health: urllib.error.URLError(ConnectionRefusedError()), root: 401})
        self.run_check("timeout", 1, "within 10 s", **{health: TimeoutError(), root: 401})
        output = self.run_check("wrong tunnel port", 1, "http://127.0.0.1:3200", **{health: 502, root: 401})
        self.assertIn("HTTP 502", output)
        self.run_check("404 on login check", 1, "HTTP 404", **{health: (200, b"ok"), root: 404})
        self.assertEqual(len(self.opener.requests), 2)
        self.run_check("no login check after a network failure", 1, "skip login check", **{health: urllib.error.URLError(socket.gaierror(1, "x"))})
        self.assertEqual(len(self.opener.requests), 1)

    def test_wrong_host_header_is_named(self):
        health, root = "/__gate/health", "/"
        for label, answers in (("root says bad_host", {health: (200, b"ok"), root: (403, b"bad_host")}),
                               ("root shows the not-set-up page", {health: (200, b"ok"), root: (403, b"<h1>This address isn't set up</h1>")}),
                               ("health says bad_host", {health: (403, b"bad_host"), root: 401})):
            output = self.run_check(label, 1, "FAIL", **answers)
            self.assertIn("the tunnel sends the wrong Host: set HTTP Host Header to client-a.example in the tunnel route (SETUP.md C.3)", output)
        self.run_check("403 from the gate for a stranger is still fine", 0, "refused (403)", **{health: (200, b"ok"), root: (403, b"No access")})
        write_client(auth__provider="cloudflare-access", auth__cloudflare={"team_domain": "https://t.cloudflareaccess.com", "aud": "x"})
        self.run_check("Access 403 page is not bad_host", 0, "from Cloudflare Access", **{health: (403, b"Access denied"), root: 403})

    def test_cloudflare_access_answers_before_the_gate(self):
        write_client(auth__provider="cloudflare-access", auth__cloudflare={"team_domain": "https://t.cloudflareaccess.com", "aud": "x"})
        self.run_check("access login page", 0, "from Cloudflare Access", **{"/__gate/health": 302, "/": 302})

    def test_refusals_never_touch_the_network(self):
        self.refused("unknown id", "check", "nope", why="no such file")
        self.refused("path in id", "check", "../sample", why="client id must match")
        write_client(hermes_version="0.1.0")
        self.refused("invalid client.yml", "check", "sample", why="hermes_version")
        self.assertEqual(self.opener.requests, [])


class FakeGateway:
    """The gateway's admin API in memory: only the calls the factory makes. Virtual keys carry a value, as Bifrost's do."""
    VK = "vk-DoNotPrint-"

    def __init__(self, providers=("anthropic",)):
        self.providers, self.vks, self.calls = list(providers), {}, []

    def call(self, method, path, body=None):
        self.calls.append((method, path))
        if path == "/api/providers":
            return {"providers": [{"name": p} for p in self.providers]}
        if (method, path) == ("GET", factory.VK_PATH):
            return {"virtual_keys": list(self.vks.values()) or None}
        if method == "POST":
            vk = {"id": f"id{len(self.calls)}", "value": f"{self.VK}{len(self.calls)}"}
        else:
            vk = self.vks[path.rsplit("/", 1)[1]]
        if method == "DELETE":
            del self.vks[path.rsplit("/", 1)[1]]
            return {"message": "deleted"}
        vk.update(body, budgets=[dict(b, current_usage=1.5) for b in body["budgets"]])
        self.vks[vk["id"]] = vk
        return {"virtual_key": vk}

    def sent(self, method):
        return [path for m, path in self.calls if m == method]


class Gateway(Base):
    def setUp(self):
        super().setUp()
        write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=25)
        self.gw = FakeGateway()
        self.fake.nets.add(factory.GATEWAY_NET)
        self.use_gateway(self.gw)
        os.environ.pop("SAMPLE_API_KEY")  # the gateway connector needs no model key in the environment

    def use_gateway(self, api):
        @contextlib.contextmanager
        def opened(root):
            yield api
        patcher = mock.patch.object(factory, "gateway_api", opened)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        code, output = cli("start", "sample")
        self.assertEqual(code, 0, output)
        return output

    def test_virtual_key_has_the_budget_and_model_and_reaches_only_the_gate_env(self):
        output = self.start()
        (vk,) = self.gw.vks.values()
        self.assertEqual((vk["name"], vk["is_active"]), ("fac-sample", True))
        self.assertEqual(vk["budgets"][0]["max_limit"], 25.0)
        self.assertEqual(vk["budgets"][0]["reset_duration"], "1M")
        self.assertEqual([(c["provider"], c["allowed_models"]) for c in vk["provider_configs"]], [("anthropic", ["claude-x"])])
        value = vk["value"]
        gate = next((a, e) for a, e in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertEqual(gate[1]["GATE_GATEWAY_VK"], value)  # the real "model key" of the gate is the virtual key
        self.assertIn("GATE_GATEWAY_VK", gate[0])  # by name only
        config = json.loads(next(x for x in gate[0] if x.startswith("GATE_CONFIG=")).removeprefix("GATE_CONFIG="))
        self.assertEqual(config["model"], {"upstream": "http://fac-gateway:8080/v1", "key_env": "GATE_GATEWAY_VK", "header": "authorization", "port": 3129})
        self.assertIn(["network", "connect", factory.GATEWAY_NET, "fac-sample-gate"], [a for a, _ in self.fake.calls])
        for args, env in self.fake.calls:  # never in argv; in no env but the gate's
            self.assertFalse(any(value in x for x in args), args[:2])
            self.assertTrue(env.get("GATE_GATEWAY_VK") is None or args[:3] == gate[0][:3])
        self.assertFalse([k for a, e in self.fake.calls if "fac-sample-hermes" in a for k, v in e.items() if value in v])
        for path in TEMP.rglob("*"):  # no file of the factory holds it
            self.assertTrue(not path.is_file() or value.encode() not in path.read_bytes(), path)
        self.assertNotIn(value, output + json.dumps(list(self.fake.files.values()), default=str))
        print("  virtual key fac-sample: $25 per month, model claude-x, value only in the gate's environment")

    def test_second_start_leaves_an_unchanged_key_alone_and_updates_a_changed_one(self):
        self.start()
        self.assertEqual(self.gw.sent("POST"), [factory.VK_PATH])
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual((self.gw.sent("POST"), self.gw.sent("PUT")), ([factory.VK_PATH], []))  # spend is not touched
        write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=40)
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual(len(self.gw.sent("PUT")), 1)
        self.assertEqual(next(iter(self.gw.vks.values()))["budgets"][0]["max_limit"], 40.0)
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)  # the explicit command does the same without a restart

    def test_key_ref_only_for_gateway_and_budget_and_model_shape(self):
        base = {"ai__connector": "gateway", "ai__model": "anthropic/claude-x", "ai__key_ref": None, "ai__base_url": None, "ai__monthly_budget": 25}
        for label, change, why in (("a key_ref", {"ai__key_ref": "SAMPLE_API_KEY"}, "ai.key_ref is not used by the gateway connector"),
                                   ("no budget", {"ai__monthly_budget": None}, "ai.monthly_budget is required"),
                                   ("zero budget", {"ai__monthly_budget": 0}, "ai.monthly_budget is required"),
                                   ("model without provider", {"ai__model": "claude-x"}, "<provider>/<model>"),
                                   ("model with empty name", {"ai__model": "anthropic/"}, "<provider>/<model>")):
            write_client(**base | change)
            self.refused(f"gateway with {label}", "generate", "sample", "--dry-run", why=why)
        write_client(**base | {"ai__model": "openrouter/meta/llama-3"})
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)  # OpenRouter names have slashes
        self.assertEqual(factory.vk_body(factory.load(TEMP, "sample"))["provider_configs"][0]["allowed_models"], ["meta/llama-3"])
        write_client(ai__connector="deepseek", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=None)  # the others still need one
        self.refused("deepseek without a key_ref", "generate", "sample", "--dry-run", why="ai.key_ref is required")

    def test_new_client_with_gateway_needs_no_key_ref(self):
        code, output = cli("new-client", "gw", "--name", "G", "--hostname", "gw.example", "--auth", "dev", "--allow-email", "a@gw.example",
                           "--connector", "gateway", "--model", "anthropic/claude-x", "--monthly-budget", "5")
        self.assertEqual(code, 0, output)
        self.assertEqual(yaml.safe_load((TEMP / "clients/gw/client.yml").read_text(encoding="utf-8"))["ai"],
                         {"connector": "gateway", "model": "anthropic/claude-x", "monthly_budget": 5.0})
        self.assertEqual([v["name"] for v in self.gw.vks.values()], ["fac-gw"])
        self.refused("gateway without a budget", "new-client", "gw2", "--name", "G", "--hostname", "gw2.example", "--auth", "dev",
                     "--allow-email", "a@gw.example", "--connector", "gateway", "--model", "anthropic/claude-x", why="monthly_budget is required")
        self.refused("anthropic without a key ref", "new-client", "an", "--name", "G", "--hostname", "an.example", "--auth", "dev",
                     "--allow-email", "a@gw.example", "--connector", "anthropic", "--model", "m", why="ai.key_ref is required")
        self.assertFalse((TEMP / "clients/an").exists())

    def test_gateway_trouble_is_refused_with_the_next_step_before_anything_is_changed(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.nets.clear()
        self.refused("gateway never set up", "start", "sample", why="gateway up")
        self.fake.nets.add(factory.GATEWAY_NET)
        self.gw.providers = ["openai"]
        self.refused("no key for the provider", "start", "sample", why="GATEWAY_ANTHROPIC_KEY")

        class Down:
            def call(self, *a, **k):
                return factory.GatewayApi("http://127.0.0.1:1", "x").call("GET", "/api/providers")
        self.use_gateway(Down())
        self.refused("gateway unreachable", "start", "sample", why="next: run `uv run factory.py gateway up`")
        self.assertFalse([a for a, _ in self.fake.calls if a[0] in ("rm", "create", "start")])  # nothing was touched

    def test_api_client_sends_basic_login_and_shows_only_the_gateways_message(self):
        import http.server, threading
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                code, body = (401, {}) if self.path == "/401" else (400, {"error": {"message": "bad budget"}, "virtual_key": {"value": "LEAK-vk"}})
                self.send_response(code)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        api = factory.GatewayApi(f"http://127.0.0.1:{server.server_port}", "pw-DoNotPrint")
        with self.assertRaises(factory.Refused) as bad:
            api.call("GET", "/x")
        self.assertIn("answered 400", str(bad.exception))
        self.assertIn("bad budget", str(bad.exception))
        self.assertNotIn("LEAK", str(bad.exception))
        with self.assertRaises(factory.Refused) as login:
            api.call("GET", "/401")
        self.assertIn("GATEWAY_ADMIN_PASSWORD", str(login.exception))
        import base64
        self.assertEqual(seen[0], "Basic " + base64.b64encode(b"admin:pw-DoNotPrint").decode())
        self.assertNotIn("pw-DoNotPrint", str(login.exception))

    def test_remove_client_deletes_the_virtual_key_and_says_so(self):
        self.start()
        code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn("deleted the gateway virtual key fac-sample", output)
        self.assertEqual(self.gw.vks, {})
        self.assertNotIn("Revoke the model key", output)  # there is none to revoke

    def test_remove_client_goes_on_when_the_gateway_is_down(self):
        self.start()

        @contextlib.contextmanager
        def down(root):
            raise factory.Refused("the gateway is not reachable (URLError)")
            yield
        with mock.patch.object(factory, "gateway_api", down):
            code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn("was NOT deleted", output)
        self.assertIn("gateway key sample --delete", output)
        self.assertFalse((TEMP / "clients/sample").exists())
        self.assertEqual(cli("gateway", "key", "sample", "--delete")[0], 0)  # works after the client is gone
        self.assertEqual(self.gw.vks, {})

    def test_list_shows_spend_over_budget_and_survives_a_gateway_that_is_down(self):
        self.start()
        self.fake.exec_out = b"200 401 200"
        code, output = cli("list")
        self.assertEqual(code, 0, output)
        self.assertIn("spend/budget", output)
        self.assertIn("$1.50/$25", output)
        self.assertEqual(self.gw.sent("GET").count(factory.VK_PATH), 2)  # start asked once, list asked once for all clients

        @contextlib.contextmanager
        def down(root):
            raise factory.Refused("the gateway is not reachable (URLError)\n  next: x")
            yield
        with mock.patch.object(factory, "gateway_api", down):
            code, output = cli("list")
        self.assertEqual(code, 0, output)
        self.assertIn("spend: the gateway is not reachable", output)

    def test_gateway_up_writes_config_without_key_values_and_makes_the_password_once(self):
        keys = {"GATEWAY_ANTHROPIC_KEY": "sk-ant-DoNotPrint", "GATEWAY_DEEPSEEK_KEY": "sk-ds-DoNotPrint"}
        os.environ.update(keys)
        self.addCleanup(lambda: [os.environ.pop(n, None) for n in keys])
        self.fake.nets.clear()
        tunnel = mock.patch.object(factory, "gateway_tunnel", contextlib.contextmanager(lambda: iter(["http://127.0.0.1:1"])))
        with tunnel, mock.patch.object(factory, "gateway_healthy", return_value=True):
            code, output = cli("gateway", "up")
            self.assertEqual(code, 0, output)
            env = (TEMP / ".env").read_text(encoding="utf-8")
            password = factory.read_env_file(TEMP / ".env")["GATEWAY_ADMIN_PASSWORD"]
            self.assertRegex(password, r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\w\s])[^\s'\"#]{12,}$")
            self.assertIn("added GATEWAY_ADMIN_PASSWORD", output)
            self.assertNotIn(password, output)
            self.assertEqual(cli("gateway", "up")[0], 0)  # again: same password, nothing appended
            self.assertEqual((TEMP / ".env").read_text(encoding="utf-8"), env)
        self.assertEqual(sorted(factory.GATEWAY_PROVIDERS), sorted(["openai", "anthropic", "gemini", "openrouter", "groq", "mistral", "xai", "deepseek"]))
        for args, extra in self.fake.calls:
            self.assertFalse(any(v in x for v in (password, *keys.values()) for x in args), args[:2])
        run = [(a, e) for a, e in self.fake.calls if a[:2] == ["run", "-d"]][0]
        self.assertEqual(run[0][run[0].index("-p") + 1], "127.0.0.1:3290:8080")  # the docker host only
        self.assertIn("unless-stopped", run[0])
        self.assertEqual(set(run[1]), {"GATEWAY_ADMIN_PASSWORD", *keys})
        self.assertEqual(run[1]["GATEWAY_ANTHROPIC_KEY"], "sk-ant-DoNotPrint")
        config = factory.gateway_config(factory.gateway_keys(TEMP))
        self.assertEqual(sorted(config["providers"]), ["anthropic", "deepseek"])  # only providers with a key
        self.assertEqual(config["providers"]["anthropic"]["keys"][0]["value"], "env.GATEWAY_ANTHROPIC_KEY")
        self.assertTrue(config["client"]["enforce_auth_on_inference"] and config["governance"]["auth_config"]["is_enabled"])
        self.assertNotIn("sk-ant", json.dumps(config))
        self.assertTrue(config["client"]["disable_content_logging"])  # what people typed is never stored
        self.assertEqual(config["client"]["log_retention_days"], 30)
        self.assertIn(factory.GATEWAY_NET, self.fake.nets)

    def test_openai_base_url_points_the_gateway_at_another_openai_style_api(self):
        self.addCleanup(lambda: os.environ.pop("GATEWAY_OPENAI_BASE_URL", None))
        self.assertIsNone(factory.gateway_openai_url(TEMP))
        self.assertNotIn("base_url", factory.gateway_config({"openai": "k"})["providers"]["openai"]["network_config"])  # no URL set: the usual address
        os.environ["GATEWAY_OPENAI_BASE_URL"] = "http://llm.example:8080/v1/"
        url = factory.gateway_openai_url(TEMP)
        self.assertEqual(url, "http://llm.example:8080")  # Bifrost adds /v1 itself
        providers = factory.gateway_config({"openai": "k", "anthropic": "k"}, url)["providers"]
        self.assertEqual(providers["openai"]["network_config"]["base_url"], url)
        self.assertNotIn("base_url", providers["anthropic"]["network_config"])  # only openai gets the URL
        self.assertEqual(providers["anthropic"]["network_config"]["max_retries"], factory.GATEWAY_RETRIES)
        for bad in ("llm.example/v1", "http://user:pw@llm.example/v1", "http://llm.example/v1?key=x", "ftp://llm.example"):
            os.environ["GATEWAY_OPENAI_BASE_URL"] = bad
            with self.assertRaises(factory.Refused) as refused:
                factory.gateway_openai_url(TEMP)
            self.assertNotIn(bad, str(refused.exception))

    def test_gateway_status_names_providers_never_values(self):
        self.fake.have.add("fac-gateway")
        self.gw.providers = ["anthropic"]
        os.environ["GATEWAY_OPENAI_KEY"] = "sk-oai-DoNotPrint"
        self.addCleanup(lambda: os.environ.pop("GATEWAY_OPENAI_KEY", None))
        code, output = cli("gateway", "status")
        self.assertEqual(code, 0, output)
        self.assertIn("providers with a key: anthropic", output)
        self.assertIn("in .env but not in the gateway (run `gateway up`): openai", output)
        self.assertNotIn("DoNotPrint", output)
        self.fake.have.clear()
        code, output = cli("gateway", "status")
        self.assertEqual(code, 1)
        self.assertIn("gateway up", output)


# ---------- night features: presets, backups for all, health, audit ----------
def put_backup(client, when):
    """A valid backup file named for `when` (UTC datetime); returns its path."""
    path = TEMP / "data/backups" / f"{client}-{when:%Y%m%d-%H%M%S}.tar.gz"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(tar_bytes("./config.yaml"))
    return path


def write_other():
    """A second company, 'other', with its own key name."""
    cfg = json.loads(json.dumps(GOOD))
    cfg.update(id="other", hostname="other.example")
    cfg["ai"]["key_ref"] = "OTHER_API_KEY"
    path = TEMP / "clients/other/client.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")


NEW = ("new-client", "acme", "--name", "Acme", "--hostname", "acme.example", "--auth", "dev", "--allow-email", "a@acme.example",
       "--key-ref", "OTHER_API_KEY")


class Presets(Base):
    def setUp(self):
        super().setUp()
        shutil.copytree(factory.ROOT / "presets", TEMP / "presets")
        os.environ["OTHER_API_KEY"] = SECRET

    def acme(self):
        return yaml.safe_load((TEMP / "clients/acme/client.yml").read_text(encoding="utf-8"))

    def test_shipped_presets_are_valid_and_listed(self):
        self.assertEqual(factory.list_presets(factory.ROOT), ["general-assistant", "sales-team", "support-desk"])
        for name in factory.list_presets(factory.ROOT):
            factory.load_preset(factory.ROOT, name)
        desk = factory.load_preset(factory.ROOT, "support-desk")
        self.assertEqual(desk["features"], {"terminal": False, "code_execution": False, "browser": False})
        self.assertIn("order number", desk["custom"]["company"]["escalation"])
        self.assertEqual(factory.load_preset(factory.ROOT, "sales-team")["features"], {"terminal": False, "code_execution": False})
        code, output = cli("presets")
        self.assertEqual(code, 0, output)
        self.assertIn("support-desk", output)

    def test_preset_is_the_default_and_the_client_loads(self):
        code, output = cli(*NEW, "--connector", "deepseek", "--model", "m", "--preset", "support-desk")
        self.assertEqual(code, 0, output)
        cfg = self.acme()
        factory.load(TEMP, "acme")  # passes the real schema
        self.assertEqual(cfg["features"], {"terminal": False, "code_execution": False, "browser": False})
        self.assertEqual(cfg["settings"]["tone"], "Polite and concise.")
        self.assertTrue(cfg["settings"]["lockdown"])
        self.assertIn("escalation: ask the customer for an order number", (self.client.parent / "acme/SOUL.md").read_text(encoding="utf-8"))
        self.assertIn("browser", (self.client.parent / "acme/config.yaml").read_text(encoding="utf-8"))

    def test_flags_beat_the_preset_and_a_preset_can_supply_connector_and_model(self):
        (TEMP / "presets/mine.yml").write_text("model: preset-model\nconnector: deepseek\nmonthly_budget: 10\nlockdown: false\n", encoding="utf-8")
        self.assertEqual(cli(*NEW, "--preset", "mine")[0], 0)
        cfg = self.acme()
        self.assertEqual((cfg["ai"]["model"], cfg["ai"]["monthly_budget"], "lockdown" in cfg["settings"]), ("preset-model", 10, False))
        shutil.rmtree(TEMP / "clients/acme")
        shutil.rmtree(TEMP / "data/clients/acme")
        self.assertEqual(cli(*NEW, "--preset", "mine", "--model", "flag-model", "--monthly-budget", "3")[0], 0)
        cfg = self.acme()
        self.assertEqual((cfg["ai"]["model"], cfg["ai"]["monthly_budget"]), ("flag-model", 3))
        shutil.rmtree(TEMP / "clients/acme")
        shutil.rmtree(TEMP / "data/clients/acme")
        (TEMP / "presets/mine.yml").write_text("lockdown: false\n", encoding="utf-8")
        self.assertEqual(cli(*NEW, "--preset", "mine", "--connector", "deepseek", "--model", "m", "--no-lockdown")[0], 0)

    def test_wrong_presets_are_refused_before_anything_is_written(self):
        flags = ("--connector", "deepseek", "--model", "m")
        bad = {"unknown key": "colour: red\n", "tone not text": "tone: [a]\n", "unknown feature": "features: {teleport: false}\n",
               "feature not boolean": "features: {terminal: maybe}\n", "negative budget": "monthly_budget: -1\n", "unknown connector": "connector: llama\n",
               "custom people": "custom: {people: {a@b.example: {k: v}}}\n", "not a mapping": "- a\n- b\n",
               "long custom value": "custom: {company: {k: " + "x" * 301 + "}}\n", "not yaml": "a: [\n"}
        for label, text in bad.items():
            (TEMP / "presets/broken.yml").write_text(text, encoding="utf-8")
            self.refused(f"preset with {label}", *NEW, *flags, "--preset", "broken", why="preset broken")
        self.refused("unknown preset", *NEW, *flags, "--preset", "nope", why="no such preset")
        for name in ("../sample", "..\\x", "Upper", "a/b", "-x"):
            self.refused(f"preset name {name!r}", *NEW, *flags, f"--preset={name}", why="preset name must match")
        (TEMP / "clients/outside.yml").write_text("tone: x\n", encoding="utf-8")
        self.refused("preset path escape", *NEW, *flags, "--preset", "../clients/outside", why="preset name must match")
        self.assertEqual((self.fake.calls, (TEMP / "clients/acme").exists(), (TEMP / "data/clients/acme").exists()), ([], False, False))
        (TEMP / "presets/toneonly.yml").write_text("tone: x\n", encoding="utf-8")  # the shipped presets all name the gateway
        self.refused("no connector anywhere", *NEW, "--model", "m", "--preset", "toneonly", why="--connector is required")
        self.assertFalse((TEMP / "clients/acme").exists())


class Backups(Base):
    def setUp(self):
        super().setUp()
        self.now = datetime.now(timezone.utc)
        self.folder = TEMP / "data/backups"
        self.fake.volumes.add("fac-sample-data")
        os.environ["OTHER_API_KEY"] = SECRET

    def names(self, client=None):
        return sorted(p.name for p in self.folder.glob("*.tar.gz") if client is None or p.name.startswith(client + "-2"))

    def test_keep_deletes_only_this_companys_older_files_and_never_the_new_one(self):
        old = [put_backup("sample", self.now - timedelta(days=d)) for d in (5, 4, 3)]
        theirs = [put_backup("other", self.now - timedelta(days=9)), put_backup("sample-x", self.now - timedelta(days=9))]
        (self.folder / "sample-notes.tar.gz").write_bytes(b"x")
        (self.folder / "sample-20200101.txt").write_bytes(b"x")
        code, output = cli("backup", "sample", "--keep", "2")
        self.assertEqual(code, 0, output)
        self.assertIn("deleted 2 older", output)
        kept = [p for p in self.folder.glob("sample-2*.tar.gz")]
        self.assertEqual(len(kept), 2)
        self.assertTrue(old[2].exists() and not old[0].exists() and not old[1].exists())  # the new one plus the newest old one
        self.assertTrue(all(p.exists() for p in theirs) and (self.folder / "sample-notes.tar.gz").exists() and (self.folder / "sample-20200101.txt").exists())
        self.assertEqual(cli("backup", "sample", "--keep", "1")[0], 0)
        self.assertEqual(len(list(self.folder.glob("sample-2*.tar.gz"))), 1)
        newest = max(self.folder.glob("sample-2*.tar.gz"))
        self.assertGreater(newest.name, old[2].name)  # the survivor is the one just made
        put_backup("sample", self.now - timedelta(days=2))
        self.assertEqual(cli("backup", "sample")[0], 0)  # no --keep: nothing deleted (and a backup in the same second as the last one no longer overwrites it)
        self.assertEqual(len(list(self.folder.glob("sample-2*.tar.gz"))), 3)

    def test_wrong_keep_is_refused_and_deletes_nothing(self):
        old = put_backup("sample", self.now - timedelta(days=3))
        self.refused("--keep 0", "backup", "sample", "--keep", "0", why="--keep must be")
        self.refused("--keep -1", "backup", "--all", "--keep", "-1", why="--keep must be")
        for bad in ("abc", "1.5", ""):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli("backup", "sample", "--keep", bad)
        print("  refused, --keep abc: argparse rejects it")
        self.assertEqual((self.names(), self.fake.calls), ([old.name], []))
        self.refused("no id and no --all", "backup", why="usage: backup")
        self.refused("id and --all", "backup", "sample", "--all", why="usage: backup")
        with self.assertRaises(factory.Refused):
            factory.backup_all(TEMP, keep=0)

    def test_all_goes_on_past_a_failing_company_and_exit_code_says_so(self):
        write_other()  # no volume for 'other': it fails
        put_backup("sample", self.now - timedelta(days=2))
        code, output = cli("backup", "--all", "--keep", "1")
        self.assertEqual(code, 1, output)
        self.assertIn("other: FAILED", output)
        self.assertIn("sample: backup", output)
        self.assertIn("1 backed up, 1 failed", output)
        self.assertEqual(len(self.names("sample")), 1)  # the old one went, the new one stays
        self.assertEqual(self.names("other"), [])
        self.fake.volumes.add("fac-other-data")
        code, output = cli("backup", "--all")
        self.assertEqual(code, 0, output)
        self.assertIn("2 backed up, 0 failed", output)
        results = factory.backup_all(TEMP)
        self.assertEqual([(r[0], r[2]) for r in results], [("other", None), ("sample", None)])

    def test_backups_lists_files_with_size_and_age(self):
        put_backup("sample", self.now - timedelta(days=3))
        put_backup("other", self.now - timedelta(hours=5))
        put_backup("sample-x", self.now - timedelta(days=1))
        (self.folder / "stray.tar.gz").write_bytes(b"x")
        code, output = cli("backups", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn("3d old", output)
        self.assertNotIn("other", output)
        self.assertNotIn("sample-x", output)
        self.assertNotIn("stray", output)
        self.assertEqual(sorted(r[1] for r in factory.list_backups(TEMP)), ["other", "sample", "sample-x"])
        (path, cid, size, created), = factory.list_backups(TEMP, "sample")
        self.assertEqual((cid, size > 0, (self.now - created).days), ("sample", True, 3))
        self.assertIn("5h old", cli("backups")[1])
        self.assertIn("no backups of nope", cli("backups", "nope")[1])
        self.refused("bad id", "backups", "../x", why="client id must match")


class Health(Base):
    def setUp(self):
        super().setUp()
        self.now = datetime.now(timezone.utc)
        write_client(settings__lockdown=True)
        put_backup("sample", self.now - timedelta(days=1))

    def report(self):
        code, output = cli("health", "--json")
        return code, output

    def problems(self):
        (row,) = factory.health_report(TEMP)
        return row["problems"]

    def test_a_healthy_company_exits_0_and_each_problem_exits_1(self):
        code, output = cli("health")
        self.assertEqual(code, 0, output)
        self.assertIn("stopped", output)
        self.assertNotIn("PROBLEM", output)
        self.assertEqual(self.problems(), [])
        write_client()  # no lock-down
        self.assertEqual(self.problems(), ["lock-down off"])
        code, output = cli("health")
        self.assertEqual(code, 1)
        self.assertIn("PROBLEM sample: lock-down off", output)
        write_client(settings__lockdown=True)
        for p in (TEMP / "data/backups").glob("*"):
            p.unlink()
        self.assertIn("no backup for", self.problems()[0])
        put_backup("sample", self.now - timedelta(days=8))
        self.assertEqual(self.problems(), ["no backup for 8 days"])
        put_backup("sample", self.now - timedelta(days=6))
        self.assertEqual(self.problems(), [])
        self.fake.have = {"fac-sample-hermes"}
        self.assertTrue(self.problems()[0].startswith("unhealthy"))
        self.assertEqual(cli("health")[0], 1)
        self.fake.have = {"fac-sample-hermes", "fac-sample-gate"}
        self.fake.exec_out = b"200 401 503"
        self.assertTrue(self.problems()[0].startswith("starting"))
        self.fake.exec_out = b"200 401 200"
        self.assertEqual((self.problems(), factory.health_report(TEMP)[0]["state"]), ([], "running"))

    def test_one_ps_call_json_has_the_fields_and_no_secret(self):
        write_other()
        self.fake.have = {"fac-sample-hermes", "fac-sample-gate"}
        self.fake.calls.clear()
        code, output = cli("health", "--json")
        self.assertEqual(code, 1, output)  # 'other' has no backup and no lock-down
        self.assertEqual([v for v in self.fake.verbs() if v.startswith("ps")], ["ps -a"])
        rows = json.loads(output)
        self.assertEqual([r["id"] for r in rows], ["other", "sample"])
        self.assertEqual(set(rows[1]), {"id", "state", "port", "spend", "budget", "percent", "backup_days", "lockdown", "problems"})
        self.assertEqual((rows[1]["state"], rows[1]["lockdown"], rows[1]["backup_days"]), ("running", True, 1))
        self.assertNotIn(SECRET, output)
        self.assertNotIn("DoNotPrint", output)
        self.assertNotIn("client-a.example", output)

    def test_docker_unreachable_and_broken_client_file(self):
        self.fake.fail["ps"] = (255, b"Cannot connect to the Docker daemon at ssh://my-server")
        self.refused("docker unreachable", "health", why="docker group")
        self.fake.fail = {}
        write_other()
        (TEMP / "clients/other/client.yml").write_text("id: other\n", encoding="utf-8")
        code, output = cli("health")
        self.assertEqual(code, 1, output)
        self.assertIn("PROBLEM other: invalid client.yml", output)
        self.assertEqual(cli("health", "--json")[0], 1)
        for root in (TEMP / "nowhere",):
            self.assertEqual(factory.health_report(root), [])


def gateway_setup(self):
    Base.setUp(self)
    write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=25)
    self.gw = FakeGateway()
    self.fake.nets.add(factory.GATEWAY_NET)
    self.use_gateway(self.gw)
    os.environ.pop("SAMPLE_API_KEY")


class HealthGateway(Base):
    setUp = gateway_setup
    use_gateway = Gateway.use_gateway
    start = Gateway.start

    def test_budget_thresholds_and_gateway_down(self):
        self.start()
        write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=25,
                     settings__lockdown=True)
        put_backup("sample", datetime.now(timezone.utc))
        (row,) = factory.health_report(TEMP)  # the fake gateway reports $1.50 spent
        self.assertEqual((row["spend"], row["budget"], row["percent"], row["problems"]), (1.5, 25.0, 6.0, []))
        code, output = cli("health")
        self.assertEqual(code, 0, output)
        self.assertIn("$1.50/$25", output)
        self.assertIn("6%", output)
        for budget, want in ((1.6, "budget 90% used"), (1.5, "budget spent"), (1.0, "budget spent")):
            write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=budget,
                         settings__lockdown=True)
            self.assertEqual(factory.health_report(TEMP)[0]["problems"], [want], budget)
        self.assertEqual(cli("health")[0], 1)
        out = cli("health", "--json")[1]
        self.assertNotIn(FakeGateway.VK, out)
        self.assertNotIn(SECRET, out)

        @contextlib.contextmanager
        def down(root):
            raise factory.Refused("the gateway is not reachable (URLError)\n  next: x")
            yield
        with mock.patch.object(factory, "gateway_api", down):
            code, output = cli("health")
            self.assertEqual(code, 1, output)  # a problem, not a crash
            self.assertIn("gateway unreachable", output)
            self.assertIsNone(factory.health_report(TEMP)[0]["spend"])


class Audit(Base):
    def setUp(self):
        super().setUp()
        self.log = TEMP / "data/audit.jsonl"
        factory._audit_warned = False
        os.environ["OTHER_API_KEY"] = SECRET

    def lines(self):
        return [json.loads(x) for x in self.log.read_text(encoding="utf-8").splitlines()] if self.log.is_file() else []

    def test_each_changing_command_writes_one_line_and_none_holds_a_secret(self):
        put_backup("sample", datetime.now(timezone.utc) - timedelta(days=3))
        steps = [("generate", ("generate", "sample")), ("start", ("start", "sample")), ("allow", ("allow", "sample", "add", "new@example.com")),
                 ("backup", ("backup", "sample", "--keep", "5")), ("restart", ("restart", "sample")), ("stop", ("stop", "sample"))]
        for command, args in steps:
            before = len(self.lines())
            code, output = cli(*args)
            self.assertEqual(code, 0, output)
            got = self.lines()
            self.assertEqual(len(got), before + 1, command)
            entry = got[-1]
            self.assertEqual((entry["who"], entry["command"], entry["client"], entry["outcome"]), ("cli", command, "sample", "ok"))
            self.assertRegex(entry["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("new@example.com", self.lines()[2]["summary"])  # emails are the owner's own record
        self.assertIn("keep 5", self.lines()[3]["summary"])
        backup_file = max((TEMP / "data/backups").glob("sample-2*.tar.gz"))
        self.fake.state = {n: "exited" for n in self.fake.have}  # stopped
        self.assertEqual(cli("restore", "sample", str(backup_file), "--confirm", "sample")[0], 0)
        self.assertEqual(self.lines()[-1]["command"], "restore")
        code, output = cli("new-client", "acme", "--name", "Acme", "--hostname", "acme.example", "--auth", "dev", "--allow-email", "a@acme.example",
                           "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--preset", "sales-team") if (
            shutil.copytree(factory.ROOT / "presets", TEMP / "presets")) else None
        self.assertEqual(code, 0, output)
        self.assertEqual((self.lines()[-1]["command"], self.lines()[-1]["client"], self.lines()[-1]["summary"]),
                         ("new-client", "acme", "preset sales-team connector deepseek"))
        self.fake.volumes.discard("fac-acme-data")
        self.assertEqual(cli("backup", "--all")[0], 1)  # acme has no volume
        self.assertEqual((self.lines()[-1]["client"], self.lines()[-1]["outcome"]), ("all", "failed"))
        self.assertEqual(cli("remove-client", "acme", "--confirm", "acme")[0], 0)
        self.assertEqual((self.lines()[-1]["command"], self.lines()[-1]["outcome"]), ("remove-client", "ok"))
        for args in (("generate", "sample", "--dry-run"), ("status", "sample"), ("list",), ("backups",), ("health",), ("presets",), ("audit",)):
            before = len(self.lines())
            cli(*args)
            self.assertEqual(len(self.lines()), before, args)  # reads and dry runs are not audited
        text = self.log.read_text(encoding="utf-8")
        for secret in (SECRET, "DoNotPrint", "GATE_", "sk-"):
            self.assertNotIn(secret, text)

    def test_refused_and_failed_commands_record_their_outcome_without_the_values(self):
        self.refused("unknown client", "start", "nope", why="no such file")
        self.assertEqual([(e["command"], e["client"], e["outcome"]) for e in self.lines()], [("start", "nope", "refused")])
        self.refused("pasted key as an allow value", "allow", "sample", "add", SECRET, why="not a valid")
        self.refused("--keep 0", "backup", "sample", "--keep", "0")
        self.refused("id that cannot exist", "generate", "../sample")
        got = self.lines()
        self.assertEqual([e["outcome"] for e in got], ["refused"] * 3)  # the impossible id is not logged
        self.assertEqual(got[1]["summary"], "add 1 entries")
        self.assertNotIn(SECRET, self.log.read_text(encoding="utf-8"))
        self.fake.fail["volume"] = (255, b"Cannot connect to the Docker daemon")
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.refused("docker unreachable", "start", "sample")
        self.assertEqual(self.lines()[-1]["outcome"], "refused")
        os.environ.pop("SAMPLE_API_KEY")
        self.fake.fail = {}
        with mock.patch.object(factory, "start", side_effect=RuntimeError(SECRET)):
            with self.assertRaises(RuntimeError):
                cli("start", "sample")
        self.assertEqual((self.lines()[-1]["outcome"], self.lines()[-1]["summary"]), ("failed", ""))
        self.assertNotIn(SECRET, self.log.read_text(encoding="utf-8"))

    def test_an_unwritable_log_warns_once_and_never_breaks_the_command(self):
        self.log.mkdir(parents=True)  # a folder where the file should be
        code, output = cli("generate", "sample")
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count("could not write data/audit.jsonl"), 1)
        code, output = cli("generate", "sample", "--force")
        self.assertEqual(code, 0, output)
        self.assertNotIn("could not write", output)  # once per process
        factory.audit_event(TEMP, "admin", "start", "sample", "ok", "")  # direct calls never raise either

    def test_audit_event_is_importable_for_the_admin_and_shapes_the_line(self):
        factory.audit_event(TEMP, "admin", "allow", "sample", "ok", "add\nsomeone@example.com " + "x" * 400)
        factory.audit_event(TEMP, "admin", "stop", None, "weird", "")
        first, second = self.lines()
        self.assertEqual(set(first), {"time", "who", "command", "client", "outcome", "summary"})
        self.assertEqual((first["who"], "\n" in first["summary"], len(first["summary"])), ("admin", False, 200))
        self.assertEqual((second["outcome"], second["client"]), ("failed", None))

    def test_audit_command_prints_filters_and_tails(self):
        for i in range(5):
            factory.audit_event(TEMP, "cli", "stop", "sample" if i % 2 == 0 else "other", "ok", f"n{i}")
        code, output = cli("audit")
        self.assertEqual((code, len(output.strip().splitlines())), (0, 5))
        self.assertIn("cli  stop  sample  ok  n0", output)
        out = cli("audit", "--tail", "2")[1]
        self.assertEqual([l.split()[-1] for l in out.strip().splitlines()], ["n3", "n4"])
        out = cli("audit", "sample")[1]
        self.assertEqual([l.split()[-1] for l in out.strip().splitlines()], ["n0", "n2", "n4"])
        self.assertIn("no audit entries for nope", cli("audit", "nope")[1])
        self.refused("--tail 0", "audit", "--tail", "0", why="--tail must be")
        self.refused("bad id", "audit", "../x", why="client id must match")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli("audit", "--tail", "many")
        self.log.write_text(self.log.read_text(encoding="utf-8") + "not json\n", encoding="utf-8")
        self.assertEqual(len(cli("audit")[1].strip().splitlines()), 5)  # a torn line is skipped


class AuditGateway(Base):
    setUp = gateway_setup
    use_gateway = Gateway.use_gateway
    start = Gateway.start

    def test_gateway_key_is_audited_without_the_key(self):
        self.start()
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)
        self.assertEqual(cli("gateway", "key", "sample", "--delete")[0], 0)
        log = (TEMP / "data/audit.jsonl").read_text(encoding="utf-8")
        got = [json.loads(x) for x in log.splitlines()]
        self.assertEqual([(e["command"], e["summary"]) for e in got[-2:]], [("gateway", "key"), ("gateway", "delete key")])
        self.assertNotIn(FakeGateway.VK, log)
        self.assertEqual(cli("gateway", "key", "../x")[0], 2)


# ---------- concurrency and idempotency (PLAN_NIGHT 12, 13, 7) ----------
class FailNth(FakeDocker):
    """FakeDocker whose n-th call (0-based, counted across the fake's life) fails like an unreachable docker; n=None: never."""

    def __init__(self, n=None):
        super().__init__()
        self.n = n

    def __call__(self, args, *rest, **kwargs):
        if self.n is not None and len(self.calls) == self.n:
            self.calls.append((list(args), {}))
            raise factory.Refused(f"docker {' '.join(args[:2])} failed: injected failure")
        return super().__call__(args, *rest, **kwargs)


def hold_lock(opener):
    """Another thread holds the lock made by opener() until the returned `release` is called."""
    got, done = threading.Event(), threading.Event()

    def hold():
        with opener():
            got.set()
            done.wait(30)

    thread = threading.Thread(target=hold)
    thread.start()
    assert got.wait(5)

    def release():
        done.set()
        thread.join()

    release.done = done
    return release


@contextlib.contextmanager
def holding(name="sample", command="backup"):
    """Another thread holds the company's lock for the length of the `with`."""
    release = hold_lock(lambda: factory.company_lock(TEMP, name, command))
    try:
        yield
    finally:
        release()


def lock_path(name="sample"):
    return TEMP / "data/locks" / f"{name}.lock"


def snapshot(fake, *folders):
    """Everything an interrupted-then-finished run must reproduce: docker's objects and the files of the given company folders."""
    files = {str(p.relative_to(TEMP)): p.read_bytes() for folder in folders for p in sorted((TEMP / folder).rglob("*")) if p.is_file()}
    return sorted(fake.have), sorted(fake.nets), sorted(fake.volumes), fake.created, fake.files, files


class Locks(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)

    def blocked_start(self, release_after, name="sample"):
        """factory.start(name) in a thread, paused inside its first `volume create`; returns (thread, result list)."""
        inside, result, fake = threading.Event(), [], self.fake

        def slow(args, *a, **k):
            if args[:2] == ["volume", "create"] and args[2] == f"fac-{name}-data" and not inside.is_set():
                inside.set()
                release_after.wait(10)
            return fake(args, *a, **k)

        patcher = mock.patch.object(factory, "docker", slow)
        patcher.start()
        self.addCleanup(patcher.stop)
        thread = threading.Thread(target=lambda: result.append(factory.start(TEMP, name)))
        thread.start()
        self.assertTrue(inside.wait(10))
        return thread, result

    def test_two_threads_starting_the_same_company_one_is_refused(self):
        release = threading.Event()
        thread, result = self.blocked_start(release)
        try:
            with self.assertRaises(factory.Refused) as caught:
                factory.start(TEMP, "sample")
            message = str(caught.exception)
            self.assertRegex(message, rf"^sample is busy: start since \d{{4}}-\d\d-\d\dT[\d:]+Z \(pid {os.getpid()}\); try again when it finishes\. .*delete data/locks/sample\.lock$")
            code, output = cli("restart", "sample")
            self.assertEqual(code, 2)
            self.assertIn("sample is busy: start since", output)
        finally:
            release.set()
            thread.join()
        self.assertEqual(result, [3200])
        self.assertFalse(lock_path().exists())
        self.assertEqual(factory.start(TEMP, "sample"), 3200)  # free again
        print(f"  refused, second start while the first runs: {message[:90]}")

    def test_two_different_companies_proceed_in_parallel(self):
        write_other()
        os.environ["OTHER_API_KEY"] = SECRET
        self.assertEqual(cli("generate", "other")[0], 0)
        release = threading.Event()
        thread, result = self.blocked_start(release)  # sample is paused half way ...
        try:
            self.assertEqual(factory.start(TEMP, "other"), 3201)  # ... and other runs to the end meanwhile, on its own port
            self.assertTrue(lock_path().exists() and not lock_path("other").exists())
        finally:
            release.set()
            thread.join()
        self.assertEqual(result, [3200])
        self.assertEqual(sorted(self.fake.have), ["fac-other-gate", "fac-other-hermes", "fac-sample-gate", "fac-sample-hermes"])
        self.assertEqual(list((TEMP / "data/locks").iterdir()), [])

    def test_changing_commands_are_refused_while_another_thread_holds_the_lock_and_reads_are_not(self):
        yml = (TEMP / "clients/sample/client.yml").read_bytes()
        with holding():
            for label, args in (("start", ("start", "sample")), ("stop", ("stop", "sample")), ("restart", ("restart", "sample")),
                                ("generate", ("generate", "sample")), ("backup", ("backup", "sample")),
                                ("allow", ("allow", "sample", "add", "x@example.com")),
                                ("restore", ("restore", "sample", "nofile.tar.gz", "--confirm", "sample")),
                                ("remove-client", ("remove-client", "sample", "--confirm", "sample")),
                                ("gateway key", ("gateway", "key", "sample")), ("gateway key --delete", ("gateway", "key", "sample", "--delete")),
                                ("migrate", ("migrate-to-gateway", "sample", "--model", "a/b", "--budget", "5")),
                                ("new-client", ("new-client", "sample", "--name", "S", "--hostname", "x.example", "--auth", "dev",
                                                "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@example.com"))):
                self.refused(label, *args, why="sample is busy: backup since")
            self.assertEqual(self.fake.calls, [])
            self.assertEqual((TEMP / "clients/sample/client.yml").read_bytes(), yml)
            with self.assertRaises(factory.Refused):
                factory.edit_client(TEMP, "sample", lambda cfg: [])
            reads = (("status", "sample"), ("list",), ("health",), ("audit",), ("backups",), ("logs", "sample"), ("presets",), ("welcome", "sample"),
                     ("drift", "sample"), ("generate", "sample", "--dry-run"), ("status",))
            for args in reads:
                self.assertNotIn("busy", cli(*args)[1], args)
        print(f"  refused while held: 12 changing commands; never blocked: {len(reads)} read-only ones")

    def test_a_lock_held_by_another_process_refuses_and_a_dead_one_is_taken_over(self):
        code = ("import sys, time\nsys.path.insert(0, sys.argv[1])\nimport factory\nfrom pathlib import Path\n"
                "import os\nwith factory.company_lock(Path(sys.argv[2]), 'sample', 'backup'):\n    print(os.getpid(), flush=True)\n    time.sleep(60)\n")
        proc = subprocess.Popen([sys.executable, "-c", code, str(factory.ROOT), str(TEMP)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.kill)
        pid = int(proc.stdout.readline())  # the interpreter's own pid (a venv launcher may sit in between: proc.pid is not it)
        self.addCleanup(lambda: factory.pid_alive(pid) and os.kill(pid, signal.SIGTERM))
        out = cli("start", "sample")[1]
        self.assertIn("sample is busy: backup since", out)
        self.assertIn(f"(pid {pid})", out)
        self.assertEqual(self.fake.calls, [])
        os.kill(pid, signal.SIGTERM)  # dies without releasing: the file stays
        if os.name != "nt":
            proc.wait(10)  # Linux lists a dead child as running until its parent (this test) has looked
        for _ in range(100):
            if not factory.pid_alive(pid):
                break
            time.sleep(0.05)
        self.assertTrue(lock_path().exists())
        code, output = cli("generate", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn(f"took over a stale lock (left by backup, pid {pid}", output)
        self.assertEqual(len([line for line in output.splitlines() if "stale" in line]), 1)
        self.assertFalse(lock_path().exists())
        print(f"  stale lock of dead pid {pid}: {output.strip().splitlines()[0][:100]}")

    def test_stale_and_unreadable_lock_files(self):
        dead = int(subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True, text=True).stdout)
        self.assertFalse(factory.pid_alive(dead))
        lock_path().parent.mkdir(parents=True, exist_ok=True)
        lock_path().write_text(json.dumps({"pid": dead, "command": "restart", "since": "2026-12-15T01:00:00Z"}))
        code, output = cli("generate", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn(f"took over a stale lock (left by restart, pid {dead} since 2026-12-15T01:00:00Z", output)
        lock_path().write_text("")  # half-written just now: a holder we cannot name yet
        self.refused("fresh empty lock", "generate", "sample", why="sample is busy: another command")
        os.utime(lock_path(), (time.time() - 60,) * 2)  # an old empty file is a crash leftover
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertFalse(lock_path().exists())
        lock_path().write_text(json.dumps({"pid": os.getpid(), "command": "backup", "since": "2026-12-15T01:00:00Z"}))
        self.refused("live pid (this one)", "generate", "sample", why=f"(pid {os.getpid()})")
        lock_path().unlink()

    def test_pid_alive(self):
        self.assertTrue(factory.pid_alive(os.getpid()))
        for bad in (0, -1, None, "12", True):
            self.assertFalse(factory.pid_alive(bad), bad)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertTrue(factory.pid_alive(proc.pid))
        finally:
            proc.kill()
            proc.wait()
        self.assertFalse(factory.pid_alive(proc.pid))

    def test_lock_is_released_after_any_exception_mid_operation(self):
        self.fake.fail["volume"] = (255, b"Cannot connect to the Docker daemon at ssh://x")
        self.assertEqual(cli("start", "sample")[0], 2)
        self.assertFalse(lock_path().exists())

        def boom(args, *a, **k):
            raise RuntimeError("boom")

        with mock.patch.object(factory, "docker", boom), self.assertRaises(RuntimeError):
            factory.start(TEMP, "sample")
        self.assertFalse(lock_path().exists())
        with self.assertRaises(KeyboardInterrupt), factory.company_lock(TEMP, "sample", "x"):
            raise KeyboardInterrupt
        self.assertFalse(lock_path().exists())
        self.fake.fail = {}
        self.assertEqual(cli("start", "sample")[0], 0)  # nothing left in the way

    def test_a_call_chain_re_enters_its_own_lock(self):
        seen = []

        def watch(args, *a, **k):
            seen.append((lock_path().exists(), lock_path("acme").exists()))
            return self.fake(args, *a, **k)

        with mock.patch.object(factory, "docker", watch):
            self.assertEqual(cli("restart", "sample")[0], 0)  # restart -> stop + start, each of which takes the lock again
            self.assertTrue(seen and all(s[0] for s in seen))
            self.assertFalse(lock_path().exists())
            with factory.company_lock(TEMP, "sample", "outer"):
                with factory.company_lock(TEMP, "sample", "inner"):
                    pass
                self.assertEqual(json.loads(lock_path().read_text())["command"], "outer")  # the inner exit did not release the outer one
            self.assertFalse(lock_path().exists())
            seen.clear()
            os.environ["OTHER_API_KEY"] = SECRET
            code, output = cli(*Idempotent.ARGS)  # new-client -> generate + start
            self.assertEqual(code, 0, output)
            self.assertTrue(seen and all(s[1] for s in seen))
            self.assertEqual(list((TEMP / "data/locks").iterdir()), [])

    def test_wait_gives_a_busy_company_time_to_finish(self):
        release = hold_lock(lambda: factory.company_lock(TEMP, "sample", "backup"))
        try:
            with self.assertRaises(factory.Refused):
                with factory.company_lock(TEMP, "sample", "x", wait=0.1):
                    pass
            threading.Timer(0.4, release.done.set).start()
            began = time.monotonic()
            with factory.company_lock(TEMP, "sample", "x", wait=10):
                self.assertGreater(time.monotonic() - began, 0.2)
        finally:
            release()

    def test_twenty_threads_allocating_ports_get_twenty_distinct_ports(self):
        ids = [f"c{i}" for i in range(20)]
        for client_id in ids:
            factory.client_dir(TEMP, client_id).mkdir(parents=True)
        barrier = threading.Barrier(20)

        def grab(client_id):
            barrier.wait()
            return factory.port_for(TEMP, client_id)

        with ThreadPoolExecutor(20) as pool:
            ports = list(pool.map(grab, ids))
        self.assertEqual(len(set(ports)), 20)
        self.assertTrue(all(p in factory.PORTS for p in ports))
        self.assertEqual([factory.port_for(TEMP, i) for i in ids], ports)  # sticky
        self.assertFalse((TEMP / "data/locks/_global.lock").exists())
        print(f"  20 threads, 20 distinct ports: {min(ports)}..{max(ports)}")

    def test_global_lock_refuses_with_its_own_name(self):
        release = hold_lock(lambda: factory.global_lock(TEMP, "gateway up"))
        try:
            with self.assertRaises(factory.Refused) as caught:
                with factory.global_lock(TEMP, "port allocation", wait=0.1):
                    pass
            self.assertIn("the factory is busy: gateway up since", str(caught.exception))
        finally:
            release()

    def test_edit_client_saves_validated_settings_under_the_lock(self):
        def tone(cfg):
            cfg["settings"]["tone"] = "Formal."
            return []

        self.assertEqual(factory.edit_client(TEMP, "sample", tone), [])
        self.assertEqual(factory.load(TEMP, "sample")["settings"]["tone"], "Formal.")
        before = (TEMP / "clients/sample/client.yml").read_bytes()
        self.assertEqual(factory.edit_client(TEMP, "sample", lambda cfg: ["not like that"]), ["not like that"])
        with self.assertRaises(factory.Refused) as caught:
            factory.edit_client(TEMP, "sample", lambda cfg: cfg["ai"].update(model="") or [])
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual((TEMP / "clients/sample/client.yml").read_bytes(), before)
        self.assertFalse(lock_path().exists())
        for bad in ("../x", "A", "_global", ""):
            with self.assertRaises(factory.Refused):
                factory.company_lock(TEMP, bad, "x")


class Idempotent(Base):
    ARGS = ("new-client", "acme", "--name", "Acme", "--contact", "h@a.example", "--hostname", "acme.example", "--auth", "dev",
            "--connector", "deepseek", "--model", "m", "--key-ref", "OTHER_API_KEY", "--allow-email", "a@acme.example")

    def setUp(self):
        super().setUp()
        os.environ["OTHER_API_KEY"] = SECRET

    def run_with(self, fake, *args):
        with mock.patch.object(factory, "docker", fake):
            return cli(*args)

    def test_new_client_fails_at_every_docker_step_and_the_same_command_finishes_it(self):
        fake = FailNth()
        code, output = self.run_with(fake, *self.ARGS)
        self.assertEqual(code, 0, output)
        want, steps = snapshot(fake, "clients/acme", "data/clients/acme"), len(fake.calls)
        self.assertGreater(steps, 15)
        self.assertNotIn("data\\clients\\acme\\creating", want[-1])
        self.assertFalse((TEMP / "data/clients/acme/creating").exists())
        for n in range(steps):
            with self.subTest(failing_docker_call=n):
                for folder in ("clients/acme", "data/clients/acme", "data/locks"):
                    shutil.rmtree(TEMP / folder, ignore_errors=True)
                fake = FailNth(n)
                code, output = self.run_with(fake, *self.ARGS)
                self.assertEqual(code, 2, output)
                self.assertIn("client.yml is kept", output)
                self.assertTrue((TEMP / "data/clients/acme/creating").is_file())
                fake.n = None
                code, output = self.run_with(fake, *self.ARGS)  # the same command again
                self.assertEqual(code, 0, output)
                self.assertIn("resuming", output)
                self.assertEqual(snapshot(fake, "clients/acme", "data/clients/acme"), want)
                self.assertFalse(lock_path("acme").exists())
        code, output = self.run_with(fake, *self.ARGS)  # and once more on a finished company: same end state
        self.assertEqual((code, snapshot(fake, "clients/acme", "data/clients/acme")), (0, want), output)
        print(f"  new-client: failed at each of {steps} docker steps, re-run finished it identically every time")

    def test_new_client_resumes_only_with_the_creating_marker(self):
        self.assertEqual(self.run_with(self.fake, *self.ARGS)[0], 0)
        marker = TEMP / "data/clients/acme/creating"
        self.assertFalse(marker.exists())

        def changing(mark):
            return [a for a, _ in self.fake.calls[mark:] if a[0] in ("run", "rm", "stop", "start", "create", "network", "cp")]

        for state, want in (("running", None), ("exited", "stopped")):  # a finished company, running or stopped: nothing happens
            self.fake.state["fac-acme-hermes"] = self.fake.state["fac-acme-gate"] = state
            mark, yml = len(self.fake.calls), (TEMP / "clients/acme/client.yml").read_bytes()
            code, output = self.run_with(self.fake, *self.ARGS)
            self.assertEqual(code, 0, output)
            self.assertIn(f"acme already exists (state: {want or state}); use start/restart", output)
            self.assertNotIn("resuming", output)
            self.assertEqual(changing(mark), [])  # nothing restarted: nobody is signed out
            self.assertEqual((TEMP / "clients/acme/client.yml").read_bytes(), yml)
        marker.write_text("new-client did not finish\n", encoding="utf-8")  # an unfinished attempt: the same command resumes it
        mark = len(self.fake.calls)
        code, output = self.run_with(self.fake, *self.ARGS)
        self.assertEqual(code, 0, output)
        self.assertIn("resuming", output)
        self.assertTrue(changing(mark))
        self.assertFalse(marker.exists())

    def test_a_different_existing_client_yml_is_still_refused_even_after_an_interrupted_attempt(self):
        fake = FailNth(8)
        self.assertEqual(self.run_with(fake, *self.ARGS)[0], 2)
        self.assertTrue((TEMP / "data/clients/acme/creating").is_file())
        before = (TEMP / "clients/acme/client.yml").read_bytes()
        other = [x if x != "Acme" else "Acme Two" for x in self.ARGS]
        fake.n = None
        code, output = self.run_with(fake, *other)
        self.assertEqual(code, 2, output)
        self.assertIn("already exists and its client.yml differs from these flags", output)
        self.assertEqual((TEMP / "clients/acme/client.yml").read_bytes(), before)
        self.assertEqual(self.run_with(fake, *self.ARGS)[0], 0)
        code, output = self.run_with(fake, *other)  # finished company, different flags: plain refusal
        self.assertEqual(code, 2)
        self.assertIn("client 'acme' already exists", output)
        self.assertNotIn("differs", output)

    def test_start_and_restart_twice_leave_the_same_state(self):
        write_client(skills=["hello"])
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        first = snapshot(self.fake, "data/clients/sample")
        self.assertEqual(cli("start", "sample")[0], 0)
        self.assertEqual(snapshot(self.fake, "data/clients/sample"), first)
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual(snapshot(self.fake, "data/clients/sample"), first)
        creates = [a for a, _ in self.fake.calls if a[:2] == ["network", "create"]]
        self.assertEqual(len(creates), 2, creates)  # inspect-before-create: once per network, not once per start
        self.assertEqual(sorted(self.fake.nets), ["fac-sample-edge", "fac-sample-int"])
        self.assertEqual(sorted(self.fake.volumes), ["fac-sample-data"])
        self.assertEqual(sorted(self.fake.have), ["fac-sample-gate", "fac-sample-hermes"])
        self.assertEqual(factory.read_state(TEMP, "sample"), {"port": 3200, "skills": ["hello"]})
        scripts = [a[a.index("-c") + 1] for a, _ in self.fake.calls if a[0] == "run" and "-c" in a and "mkdir" in a[a.index("-c") + 1]]
        self.assertEqual(len(scripts), 4)
        self.assertTrue(all("rm -rf -- hello" in s for s in scripts))  # the skills folder is cleared before every copy: nothing nests or doubles

    def test_start_and_restart_fail_at_every_docker_step_and_run_again_to_the_same_state(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        fake = FailNth()
        self.assertEqual(self.run_with(fake, "start", "sample")[0], 0)
        want, steps = snapshot(fake, "data/clients/sample"), len(fake.calls)
        for n in range(steps):
            with self.subTest(failing_start_call=n):
                fake = FailNth(n)
                self.assertEqual(self.run_with(fake, "start", "sample")[0], 2)
                fake.n = None
                self.assertEqual(self.run_with(fake, "start", "sample")[0], 0)
                self.assertEqual(snapshot(fake, "data/clients/sample"), want)
        fake = FailNth()
        self.run_with(fake, "start", "sample")
        before = len(fake.calls)
        self.assertEqual(self.run_with(fake, "restart", "sample")[0], 0)
        steps_restart = len(fake.calls) - before
        for k in range(steps_restart):
            with self.subTest(failing_restart_call=k):
                fake = FailNth()
                self.run_with(fake, "start", "sample")
                fake.n = len(fake.calls) + k
                self.assertEqual(self.run_with(fake, "restart", "sample")[0], 2)
                fake.n = None
                self.assertEqual(self.run_with(fake, "restart", "sample")[0], 0)
                self.assertEqual(snapshot(fake, "data/clients/sample"), want)
        print(f"  start: failed at each of {steps} docker steps; restart at each of {steps_restart}; re-run always gave the same state")

    def test_allow_add_of_people_already_there(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        listing = TEMP / "people.csv"
        listing.write_text("owner@example.com\nann@example.com\nbob@example.com\n", encoding="utf-8")
        self.assertEqual(cli("allow", "sample", "add", "--file", str(listing))[0], 0)
        saved = (TEMP / "clients/sample/client.yml").read_bytes()
        self.fake.calls.clear()
        code, output = cli("allow", "sample", "add", "--file", str(listing))  # the same list again: no-op success
        self.assertEqual(code, 0, output)
        self.assertIn("3 address(es) already allowed, left as they were", output)
        self.assertEqual((TEMP / "clients/sample/client.yml").read_bytes(), saved)
        self.assertFalse([a for a, _ in self.fake.calls if a[0] == "cp"])  # nothing pushed into the gate
        # typed duplicates keep their refusal (existing behaviour, tests rely on it): nothing changes either
        self.refused("typed duplicate", "allow", "sample", "add", "ann@example.com", why="already in allowed_emails")
        self.assertEqual((TEMP / "clients/sample/client.yml").read_bytes(), saved)

    def test_remove_client_twice(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        self.assertEqual(cli("remove-client", "sample", "--confirm", "sample")[0], 0)
        self.fake.calls.clear()
        with mock.patch("builtins.input", side_effect=AssertionError("must not ask")):
            code, output = cli("remove-client", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn("sample is already removed", output)
        self.assertEqual(self.fake.calls, [])


class BackupRestoreAgain(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.fake.volumes.add("fac-sample-data")
        self.folder = TEMP / "data/backups"

    def test_backup_twice_in_one_second_never_overwrites(self):
        when = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)

        class Fixed(datetime):
            @classmethod
            def now(cls, tz=None):
                return when

        with mock.patch.object(factory, "datetime", Fixed):
            self.fake.tar = tar_bytes("./config.yaml", "./one")
            self.assertEqual(cli("backup", "sample")[0], 0)
            first = (self.folder / "sample-20261215-100000.tar.gz").read_bytes()
            self.fake.tar = tar_bytes("./config.yaml", "./two")
            self.assertEqual(cli("backup", "sample")[0], 0)
            self.assertEqual(cli("backup", "sample")[0], 0)
            self.assertEqual(sorted(p.name for p in self.folder.iterdir()),
                             ["sample-20261215-100000-2.tar.gz", "sample-20261215-100000-3.tar.gz", "sample-20261215-100000.tar.gz"])
            self.assertEqual((self.folder / "sample-20261215-100000.tar.gz").read_bytes(), first)  # the first file is untouched
            code, output = cli("backups", "sample")
            self.assertEqual((code, output.count(".tar.gz")), (0, 3), output)
            self.assertEqual([p.name for p, *_ in factory.list_backups(TEMP, "sample")][0], "sample-20261215-100000-3.tar.gz")  # newest first
            code, output = cli("backup", "sample", "--keep", "2")  # -4 is new; the oldest two go
            self.assertEqual(code, 0, output)
            self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["sample-20261215-100000-3.tar.gz", "sample-20261215-100000-4.tar.gz"])
            self.assertEqual(cli("backup", "--all")[0], 0)  # the all-companies run in the same second too
            self.assertEqual(len(list(self.folder.iterdir())), 3)
        self.assertFalse(list(self.folder.glob(".tmp-*")))

    def test_restore_twice_gives_the_same_end_state(self):
        archive = TEMP / "mine.tar.gz"
        archive.write_bytes(tar_bytes("./config.yaml", "./workspace/x"))
        code, output = cli("restore", "sample", str(archive), "--confirm", "sample")
        self.assertEqual(code, 0, output)
        first, calls = self.fake.stdin_seen, [a for a, _ in self.fake.calls]
        self.fake.calls.clear()
        self.fake.stdin_seen = None
        code, output = cli("restore", "sample", str(archive), "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertEqual((self.fake.stdin_seen, [a for a, _ in self.fake.calls]), (first, calls))  # same bytes into the same volume by the same steps
        self.assertEqual(sorted(self.fake.volumes), ["fac-sample-data"])
        self.assertFalse(lock_path().exists())


class GatewayAgain(Base):
    use_gateway = Gateway.use_gateway
    start = Gateway.start

    def setUp(self):
        super().setUp()
        write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=25)
        self.gw = FakeGateway()
        self.fake.nets.add(factory.GATEWAY_NET)
        self.use_gateway(self.gw)
        os.environ.pop("SAMPLE_API_KEY")

    def counts(self):
        calls = [a for a, _ in self.fake.calls]
        return calls.count(["rm", "-f", factory.GATEWAY]), len([a for a in calls if a[:2] == ["run", "-d"]])

    def test_gateway_up_twice_leaves_a_running_unchanged_gateway_alone(self):
        os.environ["GATEWAY_ANTHROPIC_KEY"] = "sk-ant-DoNotPrint"
        self.addCleanup(lambda: os.environ.pop("GATEWAY_ANTHROPIC_KEY", None))
        self.fake.nets.clear()
        tunnel = mock.patch.object(factory, "gateway_tunnel", contextlib.contextmanager(lambda: iter(["http://127.0.0.1:1"])))
        healthy = mock.patch.object(factory, "gateway_healthy", return_value=True)
        with tunnel, healthy as answers:
            code, output = cli("gateway", "up")
            self.assertEqual(code, 0, output)
            self.assertIn("gateway: recreating it (first start)", output)
            env = (TEMP / ".env").read_bytes()
            self.assertEqual(self.counts(), (1, 1))
            code, output = cli("gateway", "up")  # same config, running, answering
            self.assertEqual(code, 0, output)
            self.assertIn("already up with this configuration: left running", output)
            self.assertEqual((self.counts(), (TEMP / ".env").read_bytes()), ((1, 1), env))  # not recreated; password not touched
            os.environ["GATEWAY_ANTHROPIC_KEY"] = "sk-ant-DoNotPrint-2"  # config changed: say so and recreate
            code, output = cli("gateway", "up")
            self.assertEqual(code, 0, output)
            self.assertIn("recreating it (its configuration changed", output)
            self.assertEqual(self.counts(), (2, 2))
            answers.side_effect = [False, True]  # unchanged but not answering: recreate
            code, output = cli("gateway", "up")
            self.assertIn("recreating it (it was running but not answering", output)
            self.assertEqual(self.counts(), (3, 3))
        password = factory.read_env_file(TEMP / ".env")["GATEWAY_ADMIN_PASSWORD"]
        for args, _ in self.fake.calls:  # the label holds a hash only
            self.assertFalse(any(v in x for v in (password, "sk-ant-DoNotPrint") for x in args), args[:2])
        label = next(x for x in self.fake.created[factory.GATEWAY] if x.startswith("factory.gateway="))
        self.assertRegex(label, r"^factory\.gateway=[0-9a-f]{16}$")
        self.assertFalse((TEMP / "data/locks/_global.lock").exists())

    def test_gateway_key_twice_does_not_touch_the_budget(self):
        self.start()
        self.assertEqual((self.gw.sent("POST"), self.gw.sent("PUT")), ([factory.VK_PATH], []))
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)
        self.assertEqual((len(self.gw.sent("POST")), self.gw.sent("PUT")), (1, []))  # no PUT: usage stays
        write_client(ai__connector="gateway", ai__model="anthropic/claude-x", ai__key_ref=None, ai__base_url=None, ai__monthly_budget=40)
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)
        self.assertEqual(cli("gateway", "key", "sample")[0], 0)
        self.assertEqual(len(self.gw.sent("PUT")), 1)  # one PUT for the one real change
        self.assertEqual(cli("gateway", "key", "sample", "--delete")[0], 0)
        self.assertEqual(cli("gateway", "key", "sample", "--delete")[0], 0)  # twice: "has no virtual key", still fine


class Migrate(Base):
    def setUp(self):
        super().setUp()
        self.gw = FakeGateway()
        Gateway.use_gateway(self, self.gw)
        self.fake.nets.add(factory.GATEWAY_NET)
        self.fake.have.add(factory.GATEWAY)
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        self.yml = TEMP / "clients/sample/client.yml"
        self.args = ("migrate-to-gateway", "sample", "--model", "anthropic/claude-x", "--budget", "30")
        self.fake.calls.clear()

    def untouched(self):
        self.assertFalse([a for a, _ in self.fake.calls if a[0] in ("create", "cp", "start", "stop", "rm")])
        self.assertEqual(self.gw.vks, {})

    def test_moves_the_company_and_names_the_key_to_revoke(self):
        code, output = cli(*self.args)
        self.assertEqual(code, 0, output)
        self.assertEqual(factory.load(TEMP, "sample")["ai"], {"connector": "gateway", "model": "anthropic/claude-x", "monthly_budget": 30.0})
        self.assertIn("revoke the old model key held in SAMPLE_API_KEY", output)
        self.assertNotIn(SECRET, output + self.yml.read_text(encoding="utf-8"))
        self.assertNotIn("base_url", self.yml.read_text(encoding="utf-8"))
        self.assertEqual([v["name"] for v in self.gw.vks.values()], ["fac-sample"])
        gate = next(a for a, _ in self.fake.calls if a[0] == "create" and "fac-sample-gate" in a)
        self.assertIn("GATE_GATEWAY_VK", gate)
        self.assertIn(["network", "connect", factory.GATEWAY_NET, "fac-sample-gate"], [a for a, _ in self.fake.calls])
        self.assertEqual(sorted(self.fake.have), sorted({factory.GATEWAY, "fac-sample-gate", "fac-sample-hermes"}))
        entry = factory.read_audit(TEMP, "sample")[-1]
        self.assertEqual((entry["command"], entry["outcome"], entry["summary"]), ("migrate-to-gateway", "ok", "budget 30"))
        self.assertFalse(lock_path().exists())
        self.refused("already on the gateway", *self.args, why="already on the gateway")
        print("  migrated: " + [line for line in output.splitlines() if "revoke" in line][0].strip()[:90])

    def test_refusals_change_nothing(self):
        saved = self.yml.read_bytes()
        cases = (("no budget", ("migrate-to-gateway", "sample", "--model", "anthropic/claude-x"), "--budget is required"),
                 ("no model", ("migrate-to-gateway", "sample", "--budget", "5"), "--model is <provider>/<model>"),
                 ("zero budget", (*self.args[:-1], "0"), "--budget is required"), ("negative budget", (*self.args[:-1], "-5"), "--budget is required"),
                 ("nan budget", (*self.args[:-1], "nan"), "--budget is required"), ("inf budget", (*self.args[:-1], "inf"), "--budget is required"),
                 ("model without provider", ("migrate-to-gateway", "sample", "--model", "claude-x", "--budget", "5"), "<provider>/<model>"),
                 ("model with empty name", ("migrate-to-gateway", "sample", "--model", "anthropic/", "--budget", "5"), "<provider>/<model>"),
                 ("uppercase provider", ("migrate-to-gateway", "sample", "--model", "Anthropic/x", "--budget", "5"), "<provider>/<model>"),
                 ("provider the gateway has no key for", ("migrate-to-gateway", "sample", "--model", "openai/gpt-x", "--budget", "5"),
                  "no key for provider 'openai'"),
                 ("unknown company", ("migrate-to-gateway", "nope", "--model", "a/b", "--budget", "5"), "no such file"))
        for label, args, why in cases:
            with self.subTest(label):
                self.refused(label, *args, why=why)
                self.assertEqual(self.yml.read_bytes(), saved)
                self.untouched()
        self.fake.have.discard(factory.GATEWAY)
        self.refused("gateway not running", *self.args, why="the gateway is not running")
        self.fake.nets.discard(factory.GATEWAY_NET)
        self.refused("gateway never set up", *self.args, why="not set up")
        self.assertEqual(self.yml.read_bytes(), saved)
        self.untouched()

    def test_a_generate_refusal_puts_the_old_client_yml_back(self):
        saved = self.yml.read_bytes()
        (self.client / "config.yaml").write_text("hand edited\n", encoding="utf-8")
        self.refused("hand-edited generated file", *self.args, why="edited by hand")
        self.assertEqual(self.yml.read_bytes(), saved)

    def test_a_failed_restart_leaves_the_company_on_the_gateway_and_says_how_to_finish(self):
        self.fake.fail["create"] = (1, b"boom")
        code, output = cli(*self.args)
        self.assertEqual(code, 2, output)
        self.assertIn("run: uv run factory.py restart sample", output)
        self.assertEqual(factory.load(TEMP, "sample")["ai"]["connector"], "gateway")
        self.assertFalse(lock_path().exists())
        self.fake.fail = {}
        self.assertEqual(cli("restart", "sample")[0], 0)
        self.assertEqual(sorted(self.fake.have), sorted({factory.GATEWAY, "fac-sample-gate", "fac-sample-hermes"}))


    def test_any_exception_while_generating_puts_the_old_client_yml_back(self):
        saved = self.yml.read_bytes()
        with mock.patch.object(factory, "generate", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            cli(*self.args)
        self.assertEqual(self.yml.read_bytes(), saved)  # byte for byte, not only after a Refused
        self.assertFalse(lock_path().exists())


def dead_pid():
    pid = int(subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True, text=True).stdout)
    assert not factory.pid_alive(pid)
    return pid


class ReviewFixes(Base):
    def test_two_takers_of_one_stale_lock_never_both_win(self):
        dead, real = dead_pid(), factory.pid_alive
        for _ in range(3):
            lock_path().parent.mkdir(parents=True, exist_ok=True)
            lock_path().write_text(json.dumps({"pid": dead, "command": "restart", "since": "2026-12-15T01:00:00Z"}))
            meet, finished, won, lost = threading.Barrier(2, timeout=5), threading.Event(), [], []

            def alive(pid):  # both takers judge the file stale before either acts on it; the second then waits for the first to finish taking it
                if pid == dead:
                    with contextlib.suppress(threading.BrokenBarrierError):
                        if meet.wait() == 1:
                            time.sleep(0.3)
                return real(pid)

            def taker():
                try:
                    with factory.company_lock(TEMP, "sample", "taker"):
                        won.append(1)
                        finished.wait(10)
                except factory.Refused as error:
                    lost.append(str(error))

            with mock.patch.object(factory, "pid_alive", alive), contextlib.redirect_stdout(io.StringIO()):
                threads = [threading.Thread(target=taker) for _ in range(2)]
                for t in threads:
                    t.start()
                for _ in range(150):
                    if lost:
                        break
                    time.sleep(0.02)
                finished.set()
                for t in threads:
                    t.join()
            self.assertEqual((len(won), len(lost)), (1, 1))
            self.assertIn("sample is busy", lost[0])
            self.assertFalse(lock_path().exists())
            self.assertEqual([p.name for p in lock_path().parent.iterdir()], [])  # no .stale-* leftovers
        print("  two takers of a stale lock: exactly one wins, 3 rounds")

    def test_release_never_deletes_a_lock_that_another_holder_now_owns(self):
        theirs = json.dumps({"pid": os.getpid(), "nonce": "not-ours", "command": "theirs", "since": "2026-12-15T01:00:00Z"})
        with factory.company_lock(TEMP, "sample", "mine"):
            self.assertIn('"nonce"', lock_path().read_text())
            lock_path().write_text(theirs)  # a taker judged ours stale and made its own
        self.assertEqual(lock_path().read_text(), theirs)
        lock_path().unlink()
        with factory.company_lock(TEMP, "sample", "mine"):
            pass
        self.assertFalse(lock_path().exists())  # our own file is still deleted

    def test_a_live_pid_that_began_at_another_time_is_a_reused_pid_and_stale(self):
        began = factory.proc_start(os.getpid())
        self.assertIsNotNone(began)
        body = {"pid": os.getpid(), "began": began, "command": "backup", "since": "2026-12-15T01:00:00Z"}
        lock_path().parent.mkdir(parents=True, exist_ok=True)
        lock_path().write_text(json.dumps(body))
        self.refused("same process", "generate", "sample", why="delete data/locks/sample.lock")
        lock_path().write_text(json.dumps({**body, "began": began - 123456789}))  # same pid number, another process
        code, output = cli("generate", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn(f"took over a stale lock (left by backup, pid {os.getpid()}", output)
        self.assertFalse(lock_path().exists())

    def test_a_failed_unpause_is_loud_and_the_archive_is_kept(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        self.assertEqual(cli("start", "sample")[0], 0)
        self.fake.fail["unpause"] = (1, b"Error response from daemon: boom")
        code, output = cli("backup", "sample")
        self.assertEqual(code, 2, output)
        self.assertIn("fac-sample-hermes is still PAUSED: run `docker unpause fac-sample-hermes` (or restart sample)", output)
        (name,) = [p.name for p in (TEMP / "data/backups").iterdir()]
        self.assertIn(name, output)
        self.assertEqual(factory.read_audit(TEMP, "sample")[-1]["outcome"], "refused")
        self.fake.fail = {}
        self.assertEqual(cli("backup", "sample")[0], 0)  # unpause fine: exit 0 as before

    def test_non_finite_budgets_are_refused_everywhere(self):
        for bad in (float("inf"), float("nan")):
            write_client(ai__monthly_budget=bad)
            with self.assertRaises(factory.Refused) as caught:
                factory.load(TEMP, "sample")
            self.assertIn("finite", str(caught.exception))
        write_client()
        (TEMP / "presets").mkdir(exist_ok=True)
        base = ("new-client", "acme", "--name", "Acme", "--hostname", "acme.example", "--auth", "dev", "--connector", "deepseek", "--model", "m",
                "--key-ref", "OTHER_API_KEY", "--allow-email", "a@acme.example")
        for text in ("inf", "nan", "-inf"):
            self.refused(f"--monthly-budget {text}", *base, f"--monthly-budget={text}", why="finite")
        for value in (".inf", ".nan"):
            (TEMP / "presets/wild.yml").write_text(f"monthly_budget: {value}\n", encoding="utf-8")
            with self.assertRaises(factory.Refused) as caught:
                factory.load_preset(TEMP, "wild")
            self.assertIn("finite", str(caught.exception))
            self.refused(f"preset {value}", *base, "--preset", "wild", why="finite")
        self.assertFalse((TEMP / "clients/acme").exists())

    def test_restore_of_another_companys_backup_needs_from_other(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        other, mine = TEMP / "other-20261215-100000.tar.gz", TEMP / "sample-20261215-100000.tar.gz"
        for path in (other, mine):
            path.write_bytes(tar_bytes("./config.yaml", "./workspace/x"))
        self.refused("another company's file", "restore", "sample", str(other), "--confirm", "sample", why="--from-other other")
        self.refused("wrong --from-other", "restore", "sample", str(other), "--confirm", "sample", "--from-other", "third", why="--from-other other")
        self.refused("--from-other on its own file", "restore", "sample", str(mine), "--confirm", "sample", "--from-other", "other", why="does not match")
        self.assertFalse(any(v.startswith(("run", "volume create")) for v in self.fake.verbs()))  # nothing was wiped
        code, output = cli("restore", "sample", str(other), "--confirm", "sample", "--from-other", "other")
        self.assertEqual((code, self.fake.stdin_seen), (0, other.read_bytes()), output)
        self.assertEqual(cli("restore", "sample", str(mine), "--confirm", "sample")[0], 0)  # its own file: no flag needed

    def test_health_says_status_unknown_when_only_the_state_could_not_be_read(self):
        write_client(settings__lockdown=True)
        put_backup("sample", datetime.now(timezone.utc))
        with mock.patch.object(factory, "status", side_effect=factory.Refused("docker exec failed: boom\nsecond line")):
            (row,) = factory.health_report(TEMP)
        self.assertEqual((row["state"], row["problems"]), ("unknown", ["status unknown: docker exec failed: boom"]))
        self.assertEqual(row["lockdown"], True)
        write_client(ai__model=None)  # load() fails: that stays "invalid client.yml"
        (row,) = factory.health_report(TEMP)
        self.assertTrue(row["problems"][0].startswith("invalid client.yml"), row)


class LibreChat(Base):
    def setUp(self):
        super().setUp()
        self.write()

    def write(self, **changes):
        write_client(**{"hermes_version": None, "librechat_version": next(iter(factory.librechat.IMAGES)), **changes})

    def up(self):
        self.assertEqual(cli("generate", "sample")[0], 0)
        code, output = cli("start", "sample")
        self.assertEqual(code, 0, output)

    def create(self, role):
        return self.fake.created[f"fac-sample-{role}"]

    def test_wrong_input_is_refused(self):
        for label, changes, why in (
                ("both versions", {"hermes_version": "1.0.3"}, "exactly one"), ("neither version", {"librechat_version": None}, "exactly one"),
                ("egress_allow", {"egress_allow": ["a.example:443"]}, "Hermes only"), ("skills", {"skills": ["hello"]}, "Hermes only"),
                ("features", {"features": {"terminal": False}}, "Hermes only"),
                ("settings for single people", {"custom": {"people": {"owner@example.com": {"pay": "high"}}}}, "custom.people is for Hermes only"),
                ("anthropic connector", {"ai__connector": "anthropic", "ai__base_url": None}, "does not work with LibreChat"),
                ("lockdown false", {"settings__lockdown": False}, "cannot be false"),
                ("five starters", {"settings__starters": list("abcde")}, "maxItems"),
                ("starter of 121 characters", {"settings__starters": ["x" * 121]}, "maxLength"), ("no starters", {"settings__starters": []}, "minItems")):
            self.write(**changes)
            self.refused(label, "generate", "sample", "--dry-run", why=why)
        write_client(settings__starters=["Hi"])  # Hermes
        self.refused("starters with Hermes", "generate", "sample", "--dry-run", why="LibreChat only")
        self.write(settings__starters=["x" * 120])
        self.assertEqual(cli("generate", "sample", "--dry-run")[0], 0)  # 120 is still fine

    def test_render_is_one_enforced_assistant_with_no_secret(self):
        text = factory.render(factory.load(TEMP, "sample"))["librechat.yaml"]
        config = yaml.safe_load(text)
        (spec,) = config["modelSpecs"]["list"]
        self.assertTrue(config["modelSpecs"]["enforce"])
        self.assertEqual(spec["preset"]["model"], "mock")
        self.assertIn("Plain, friendly and brief.", spec["preset"]["promptPrefix"])
        self.assertEqual(spec["conversation_starters"], factory.librechat.STARTERS)
        self.assertEqual(config["endpoints"]["custom"][0]["apiKey"], "${GATE_MODEL_TOKEN}")
        self.assertNotIn(SECRET, text)
        self.write(settings__starters=["One?", "Two?"])
        spec = yaml.safe_load(factory.render(factory.load(TEMP, "sample"))["librechat.yaml"])["modelSpecs"]["list"][0]
        self.assertEqual(spec["conversation_starters"], ["One?", "Two?"])

    def test_start_makes_db_chat_gate_and_no_secret_in_any_argument(self):
        self.up()
        self.assertEqual(set(self.fake.created), {"fac-sample-db", "fac-sample-chat", "fac-sample-gate"})  # no Hermes
        for name, args in self.fake.created.items():
            self.assertEqual("-p" in args, name.endswith("gate"), name)  # only the gate publishes a port
            if name.endswith("gate"):
                self.assertTrue(args[args.index("-p") + 1].startswith("127.0.0.1:"))
            else:
                self.assertEqual(args[args.index("--network") + 1], "fac-sample-int")  # and the others see nothing else
        gate_env = next(e for a, e in self.fake.calls if a[:1] == ["create"] and "fac-sample-gate" in a)
        config = json.loads(next(x for x in self.create("gate") if x.startswith("GATE_CONFIG=")).partition("=")[2])
        self.assertEqual((config["app"], config["oidc"], config["upstream"]), ("librechat", {"host": "fac-sample-gate", "port": 8443}, "http://fac-sample-chat:3080"))
        secrets = {"private key": "FAKE-OIDC-KEY", "oidc secret": gate_env["GATE_OIDC_SECRET"], "model token": gate_env["GATE_MODEL_TOKEN"], "model key": SECRET}
        for label, value in secrets.items():
            for args, extra in self.fake.calls:
                self.assertFalse(any(value in x for x in args), (label, args[:2]))  # never an argument
                if args[0] == "create" and "fac-sample-gate" not in args and label in ("private key", "model key"):
                    self.assertNotIn(value, "".join(extra.values()), (label, args[:3]))  # only the gate gets these
            self.assertIn(value, "".join(gate_env.values()), label)
        ca = self.fake.files[factory.librechat.CA_FILE].decode()
        self.assertIn("FAKECERT", ca)
        self.assertNotIn("FAKE-OIDC-KEY", ca)
        self.assertIn(factory.librechat.CONFIG_FILE, self.fake.files)

    def test_stop_status_logs_and_drift(self):
        self.up()
        code, output = cli("status", "sample")
        self.assertEqual((code, "running" in output), (0, True), output)
        self.fake.exec_out = b"200 401 503"
        code, output = cli("status", "sample")
        self.assertEqual(code, 1)
        self.assertIn("LibreChat answered 503", output)
        self.fake.exec_out = b"200 401 200"
        self.fake.have.discard("fac-sample-db")
        self.assertIn("unhealthy: db is not running", cli("status", "sample")[1])
        self.fake.have.add("fac-sample-db")
        self.assertEqual(cli("drift", "sample"), (0, "no drift\n"))
        self.fake.files[factory.librechat.CONFIG_FILE] = b"edited by hand"
        code, output = cli("drift", "sample")
        self.assertEqual(code, 1)
        self.assertIn("librechat.yaml", output)
        self.fake.calls.clear()
        cli("logs", "sample")
        self.assertEqual([a[-1] for a, _ in self.fake.calls], ["fac-sample-gate", "fac-sample-chat", "fac-sample-db"])
        self.fake.calls.clear()
        cli("logs", "sample", "--app")
        self.assertEqual([a[-1] for a, _ in self.fake.calls], ["fac-sample-chat", "fac-sample-db"])
        self.fake.calls.clear()
        self.assertEqual(cli("stop", "sample")[0], 0)
        self.assertEqual(sorted(self.fake.calls[0][0]), ["fac-sample-chat", "fac-sample-db", "fac-sample-gate", "stop"])

    def test_backup_pauses_the_database_and_restore_wants_the_right_kind_of_archive(self):
        self.up()
        self.fake.tar = tar_bytes("./WiredTiger", "./collection-0.wt")
        self.fake.calls.clear()
        self.assertEqual(cli("backup", "sample")[0], 0)
        self.assertEqual([v for v in self.fake.verbs() if "pause" in v], ["pause fac-sample-db", "unpause fac-sample-db"])
        run = next(a for a, _ in self.fake.calls if a[0] == "run")
        self.assertIn("fac-sample-data:/data/db:ro", run)
        self.assertIn(factory.librechat.MONGO, run)
        mongo, hermes = TEMP / "mongo.tar.gz", TEMP / "hermes.tar.gz"
        mongo.write_bytes(tar_bytes("./WiredTiger"))
        hermes.write_bytes(tar_bytes("./config.yaml"))
        self.refused("restore needs the chat container stopped", "restore", "sample", str(mongo), "--confirm", "sample", why="still running")
        self.fake.have = {"fac-sample-db"}
        self.refused("restore needs the database stopped", "restore", "sample", str(mongo), "--confirm", "sample", why="fac-sample-db still running")
        self.fake.have = set()
        self.refused("a Hermes backup for a LibreChat company", "restore", "sample", str(hermes), "--confirm", "sample", why="no WiredTiger")
        self.assertEqual(cli("restore", "sample", str(mongo), "--confirm", "sample")[0], 0)
        write_client()  # Hermes again
        self.refused("a LibreChat backup for a Hermes company", "restore", "sample", str(mongo), "--confirm", "sample", why="no config.yaml")

    def test_remove_client_removes_all_the_containers_even_with_a_broken_client_yml(self):
        self.up()
        self.fake.calls.clear()
        self.assertEqual(cli("remove-client", "sample", "--confirm", "sample")[0], 0)
        self.assertIn(["rm", "-fv", "fac-sample-gate", "fac-sample-hermes", "fac-sample-chat", "fac-sample-db"], [a for a, _ in self.fake.calls])
        self.write()
        (TEMP / "clients/sample/client.yml").write_text("a: [unclosed", encoding="utf-8")
        code, output = cli("remove-client", "sample", "--confirm", "sample")
        self.assertEqual(code, 0, output)
        self.assertIn(["rm", "-fv", "fac-sample-gate", "fac-sample-hermes", "fac-sample-chat", "fac-sample-db"], [a for a, _ in self.fake.calls])

    def test_new_client_librechat_locks_down_and_without_app_it_is_hermes(self):
        (TEMP / "presets").mkdir()
        (TEMP / "presets/mine.yml").write_text("tone: Kind.\nstarters: [\"Hello?\"]\nfeatures: {terminal: false}\n", encoding="utf-8")
        os.environ.update(OTHER_API_KEY=SECRET, THIRD_API_KEY=SECRET)
        self.addCleanup(os.environ.pop, "THIRD_API_KEY", None)
        base = (*NEW, "--connector", "deepseek", "--model", "m")
        self.refused("--no-lockdown with LibreChat", *base, "--app", "librechat", "--no-lockdown", why="Hermes only")
        self.assertFalse((TEMP / "clients/acme").exists())
        code, output = cli(*base, "--app", "librechat", "--preset", "mine")
        self.assertEqual(code, 0, output)
        cfg = yaml.safe_load((TEMP / "clients/acme/client.yml").read_text(encoding="utf-8"))
        self.assertEqual((cfg["librechat_version"], "hermes_version" in cfg, "features" in cfg), (next(iter(factory.librechat.IMAGES)), False, False))
        self.assertEqual((cfg["settings"]["lockdown"], cfg["settings"]["starters"]), (True, ["Hello?"]))
        self.assertIn("fac-acme-chat", self.fake.created)
        code, output = cli("new-client", "acme2", *NEW[2:-1], "THIRD_API_KEY", "--connector", "deepseek", "--model", "m")
        self.assertEqual(code, 0, output)
        self.assertIn("hermes_version", (TEMP / "clients/acme2/client.yml").read_text(encoding="utf-8"))
        self.assertIn("fac-acme2-hermes", self.fake.created)

    def test_health_counts_it_as_locked_down_and_lists_companies_in_id_order(self):
        put_backup("sample", datetime.now(timezone.utc))
        write_other()
        put_backup("other", datetime.now(timezone.utc))
        rows = factory.health_report(TEMP)
        self.assertEqual([r["id"] for r in rows], ["other", "sample"])
        self.assertEqual(rows[1]["lockdown"], True)  # no settings.lockdown in client.yml, yet nothing to warn about
        self.assertEqual(rows[1]["problems"], [])
        self.assertEqual(rows[0]["problems"], ["lock-down off"])  # the Hermes one

    def test_welcome_says_whether_accounts_are_private(self):
        login = {"auth__provider": "cloudflare-access", "auth__cloudflare": {"team_domain": "https://t.cloudflareaccess.com", "aud": "x"}}
        self.write(**login)
        output = cli("welcome", "sample")[1]
        self.assertIn("own private account", output)
        self.assertNotIn("shares one assistant", output)
        write_client(**login)
        output = cli("welcome", "sample")[1]
        self.assertIn("shares one assistant", output)
        self.assertNotIn("private account", output)


CERT = "-----BEGIN ARGO TUNNEL TOKEN-----\nCERT-DoNotPrint-91\n-----END ARGO TUNNEL TOKEN-----\n"
TUNNEL_ID = "11111111-2222-3333-4444-555555555555"
TUNNEL_SECRET = "TunnelSecret-DoNotPrint-55"


class FakeCloudflared(FakeDocker):
    """FakeDocker + the one-off cloudflared containers: `create` makes tunnel.json, `route dns` answers per hostname."""

    def __init__(self):
        super().__init__()
        self.routes, self.create_answer = {}, None  # hostname -> (exit code, text); (exit code, text) for `create`
        self.write_json = True
        self.etc = None  # what was copied into fac-tunnel:/etc/cloudflared (file name -> bytes)
        self.network_connect = {}  # container -> (exit code, stderr) for `network connect fac-tunnel-net <container>`

    def __call__(self, args, env_extra=None, input=None, check=True, stdout=None, stdin=None):
        a = list(args)
        if a[:3] == ["start", "-a", factory.TUNNEL_SETUP]:
            self.calls.append((a, {}))
            command = self.created[factory.TUNNEL_SETUP][self.created[factory.TUNNEL_SETUP].index(factory.TUNNEL_IMAGE) + 1:]
            if "create" in command:
                rc, text = self.create_answer or (0, f"Created tunnel {command[-1]} with id {TUNNEL_ID}")
                if rc == 0 and self.write_json:
                    self.files["/tmp/tunnel.json"] = json.dumps({"AccountTag": "acc", "TunnelSecret": TUNNEL_SECRET, "TunnelID": TUNNEL_ID}).encode()
            else:
                host = command[-1]
                rc, text = self.routes.get(host, (0, f"2026-12-20T10:00:00Z INF Added CNAME {host} which will route to this tunnel tunnelID={TUNNEL_ID}"))
            return factory.finish(factory.Done(rc, b"", text.encode()), a, check)
        if a[:3] == ["network", "connect", factory.TUNNEL_NET] and a[3] in self.network_connect:
            self.calls.append((a, {}))
            rc, err = self.network_connect[a[3]]
            return factory.finish(factory.Done(rc, b"", err.encode()), a, check)
        if a[0] == "cp" and a[2].startswith(f"{factory.TUNNEL}:"):
            self.etc = {p.name: p.read_bytes() for p in Path(a[1]).iterdir()}
        return super().__call__(args, env_extra, input, check, stdout, stdin)

    def routed(self):
        return [a[-1] for a, _ in self.calls if a[0] == "create" and a[2] == factory.TUNNEL_SETUP and "route" in a]


def tunnel_company(client_id, host, **changes):
    """A company that may get a public address: Cloudflare Access login, gate on the usual port."""
    cfg = json.loads(json.dumps(GOOD))
    cfg.update(id=client_id, hostname=host, name=client_id.title())
    cfg["ai"]["key_ref"] = f"{client_id.upper()}_API_KEY"
    cfg["auth"] = {"provider": "cloudflare-access", "cloudflare": {"team_domain": "https://t.cloudflareaccess.com", "aud": "x"},
                   "allowed_emails": ["o@example.com"]}
    cfg.update(changes)
    path = TEMP / f"clients/{client_id}/client.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")


class Tunnel(Base):
    def setUp(self):
        super().setUp()
        self.fake = FakeCloudflared()
        patcher = mock.patch.object(factory, "docker", self.fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cf = TEMP / "data/cloudflare"
        self.cf.mkdir(parents=True)
        (self.cf / "cert.pem").write_text(CERT, encoding="utf-8")
        tunnel_company("acme", "acme.com")
        tunnel_company("beta", "beta.com")

    def up(self, code=0):
        got, output = cli("tunnel", "up")
        self.assertEqual(got, code, output)
        return output

    def config(self):
        return yaml.safe_load((self.cf / "config.yml").read_text(encoding="utf-8"))

    def hosts(self):
        return [r["hostname"] for r in self.config()["ingress"] if "hostname" in r]

    def calls(self, *verb):
        return [a for a, _ in self.fake.calls if a[:len(verb)] == list(verb)]

    def test_without_the_certificate_it_refuses_and_names_the_login_command(self):
        (self.cf / "cert.pem").unlink()
        code, output = cli("tunnel", "up")
        self.assertEqual(code, 2, output)
        self.assertIn(f"docker run --rm -v {self.cf}:/home/nonroot/.cloudflared cloudflare/cloudflared:2026.12.2 tunnel login", output)
        self.assertEqual(self.fake.calls, [])
        print("  refused, no certificate: the login command is named, docker untouched")

    def test_a_file_that_is_not_a_cloudflare_certificate_is_refused(self):
        (self.cf / "cert.pem").write_text("hello\n", encoding="utf-8")
        code, output = cli("tunnel", "up")
        self.assertEqual(code, 2, output)
        self.assertIn("tunnel login", output)
        self.assertEqual(self.fake.calls, [])

    def test_login_command_text_and_state_without_files(self):
        self.assertEqual(factory.tunnel_login(TEMP), f"docker run --rm -v {TEMP / 'data/cloudflare'}:/home/nonroot/.cloudflared "
                                                     "cloudflare/cloudflared:2026.12.2 tunnel login")
        (self.cf / "cert.pem").unlink()
        self.assertEqual(factory.tunnel_state(TEMP), {"cert": False, "created": False, "running": False, "hosts": []})

    def test_first_run_makes_the_tunnel_with_a_throwaway_container(self):
        self.up()
        made = self.calls("create", "--name", factory.TUNNEL_SETUP)
        self.assertEqual(len(made), 3)  # the tunnel, then one route per company
        create = made[0]
        self.assertRegex(create[create.index(factory.TUNNEL_IMAGE) + 1:][-1], r"^factory-[0-9a-f]{6}$")
        self.assertEqual(create[3:], [factory.TUNNEL_IMAGE, "tunnel", "--origincert", "/tmp/cert.pem", "create", "--credentials-file", "/tmp/tunnel.json",
                                      create[-1]])
        self.assertIn(["cp", str(self.cf / "cert.pem"), f"{factory.TUNNEL_SETUP}:/tmp/cert.pem"], self.calls("cp"))
        self.assertIn(["cp", f"{factory.TUNNEL_SETUP}:/tmp/tunnel.json", "-"], self.calls("cp"))
        self.assertEqual(json.loads((self.cf / "tunnel.json").read_text(encoding="utf-8"))["TunnelID"], TUNNEL_ID)
        self.assertEqual(self.config()["tunnel"], TUNNEL_ID)
        self.assertNotIn(factory.TUNNEL_SETUP, self.fake.have)  # removed, every time
        print("  tunnel created by one throwaway container, tunnel.json saved, container removed")

    def test_routes_exactly_the_public_companies(self):
        tunnel_company("loc", "loc.localhost")
        tunnel_company("tail", "box.tail1.ts.net")
        tunnel_company("tst", "x.test")
        tunnel_company("ex", "x.example")
        tunnel_company("port", "port.com:8445")
        tunnel_company("dev", "dev.com", auth={"provider": "dev", "allowed_emails": ["o@example.com"]})
        output = self.up()
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com"])
        self.assertEqual(self.hosts(), ["acme.com", "beta.com"])
        self.assertIn("test login", output)  # why the dev company stays private
        self.assertRegex(output, r"dev\s+dev\.com\s+not public")
        for words in ("loc.localhost", "box.tail1.ts.net", "x.test", "x.example", "port.com:8445"):
            self.assertRegex(output, rf"{re.escape(words)}\s+not public", words)
        print("  routed only acme.com and beta.com; dev, port, .localhost, .ts.net, .test, .example stay private")

    def test_tunnel_private_names_the_reason(self):
        load = lambda c: factory.load(TEMP, c)
        for client_id, host, reason in (("acme", "acme.com", None), ("a1", "a.com:8445", "address with a port"), ("a2", "a.localhost", "test address"),
                                        ("a4", "b.ts.net", "test address"), ("a5", "x.test", "test address"),
                                        ("a6", "x.example", "test address")):
            tunnel_company(client_id, host)
            self.assertEqual(factory.tunnel_private(load(client_id)), reason, host)
        tunnel_company("a3", "x.TS.net")  # capitals cannot get past the list of private names: the file itself is refused
        with self.assertRaises(factory.Refused):
            load("a3")
        tunnel_company("d", "d.com", auth={"provider": "dev", "allowed_emails": ["o@example.com"]})
        self.assertEqual(factory.tunnel_private(load("d")), "test login")

    def test_dns_records_are_never_overwritten(self):
        self.up()
        for args, _ in self.fake.calls:
            self.assertNotIn("--overwrite-dns", args)
            self.assertFalse(args[0] != "inspect" and "-f" in args)
        for args in self.calls("create", "--name", factory.TUNNEL_SETUP)[1:]:
            self.assertEqual(args[args.index("--origincert") + 2:][:2], ["route", "dns"])
            self.assertEqual(args[-2], TUNNEL_ID)

    def test_a_name_that_cannot_be_connected_is_reported_and_the_others_still_are(self):
        self.fake.routes["acme.com"] = (1, "2026-12-20T10:00:00Z ERR Failed to add route: code: 1003, reason: An A, AAAA, or CNAME record with that host already exists." + " x" * 200)
        output = self.up(1)
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com"])  # went on to the next one
        self.assertEqual(self.hosts(), ["beta.com"])
        line = next(l for l in output.splitlines() if "acme.com" in l)
        self.assertIn("NOT connected", line)
        self.assertIn("already exists", line)
        self.assertLessEqual(len(line), 300)  # cloudflared's line is cut at 200 characters
        self.assertIn(factory.TUNNEL, self.fake.have)  # the connected one is served
        print("  acme.com refused by Cloudflare: reported, beta.com connected, exit 1")

    def test_only_an_answer_naming_this_tunnel_counts_as_connected(self):
        self.fake.routes["acme.com"] = (0, f"acme.com is already configured to route to your tunnel tunnelID={TUNNEL_ID}")
        self.fake.routes["beta.com"] = (0, "beta.com is already configured to route to your tunnel tunnelID=99999999-2222-3333-4444-555555555555")
        output = self.up(1)
        self.assertEqual(self.hosts(), ["acme.com"])
        self.assertRegex(output, r"beta\.com\s+NOT connected")

    def test_an_address_outside_the_allowed_domain_is_not_connected_and_stops_further_stray_records(self):
        tunnel_company("zed", "zed.org")
        tunnel_company("sub", "app.mine.net")
        for host in ("acme.com", "zed.org", "beta.com"):
            self.fake.routes[host] = (0, f"INF Added CNAME {host}.mine.net which will route to this tunnel tunnelID={TUNNEL_ID}")
        output = self.up(1)
        self.assertEqual(self.fake.routed(), ["acme.com", "app.mine.net"])  # acme.com showed the zone; beta.com and zed.org were not asked
        self.assertEqual(self.hosts(), ["app.mine.net"])
        line = next(l for l in output.splitlines() if "acme.com" in l)
        self.assertIn("not under the domain that was allowed (mine.net)", line)
        self.assertIn("acme.com.mine.net", line)  # the stray record, to delete
        self.assertRegex(output, r"beta\.com\s+NOT connected: not under")

    def test_the_answer_must_name_exactly_this_host(self):
        self.fake.routes["acme.com"] = (0, f"INF Added CNAME ACME.com which will route to this tunnel tunnelID={TUNNEL_ID}")
        self.fake.routes["beta.com"] = (0, f"INF Added CNAME BETA.COM.x.net which will route to this tunnel tunnelID={TUNNEL_ID}")
        self.up(1)
        self.assertEqual(self.hosts(), ["acme.com"])  # compared without case; a longer name is not this host

    def test_two_companies_with_one_address_are_not_both_connected(self):
        tunnel_company("zed", "acme.com")
        output = self.up(1)
        self.assertEqual(self.hosts(), ["acme.com", "beta.com"])
        self.assertEqual(self.config()["ingress"][0]["service"], "http://fac-acme-gate:8080")
        self.assertRegex(output, r"zed\s+acme\.com\s+NOT connected")
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com"])

    def test_company_whose_client_yml_does_not_load_is_skipped(self):
        (TEMP / "clients/broken").mkdir()
        (TEMP / "clients/broken/client.yml").write_text("id: [\n", encoding="utf-8")
        output = self.up()
        self.assertRegex(output, r"broken\s+skipped")
        self.assertEqual(self.hosts(), ["acme.com", "beta.com"])

    def test_a_connected_company_whose_client_yml_breaks_keeps_its_address(self):
        self.up()
        joined = len(self.calls("network", "connect", factory.TUNNEL_NET, "fac-beta-gate"))
        (TEMP / "clients/beta/client.yml").write_text("id: [\n", encoding="utf-8")
        output = self.up(1)
        self.assertEqual(self.hosts(), ["acme.com", "beta.com"])
        self.assertRegex(output, r"beta\s+beta\.com\s+kept as it was")
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 1)  # the tunnel is left alone
        self.assertEqual(len(self.calls("network", "connect", factory.TUNNEL_NET, "fac-beta-gate")), joined)  # unreadable: never joined again

    def test_config_file_has_the_404_rule_last(self):
        self.up()
        config = self.config()
        self.assertEqual(config["credentials-file"], "/etc/cloudflared/tunnel.json")
        self.assertEqual(config["ingress"], [{"hostname": "acme.com", "service": "http://fac-acme-gate:8080"},
                                             {"hostname": "beta.com", "service": "http://fac-beta-gate:8080"}, {"service": "http_status:404"}])
        self.assertEqual(self.fake.etc["config.yml"], (self.cf / "config.yml").read_bytes())
        self.assertEqual(self.fake.etc["tunnel.json"], (self.cf / "tunnel.json").read_bytes())
        self.assertEqual(sorted(p.name for p in self.cf.iterdir()), ["cert.pem", "config.yml", "tunnel.json"])  # no staging folder is left

    def test_the_tunnel_container_is_private_and_limited(self):
        self.up()
        (made,) = self.calls("create", "--name", factory.TUNNEL)
        label = next(x for x in made if x.startswith("factory.tunnel="))
        self.assertEqual(made, ["create", "--name", "fac-tunnel", "--restart", "unless-stopped", "--network", "fac-tunnel-net", "--label", label,
                                "--log-opt", "max-size=10m", "--log-opt", "max-file=3", factory.TUNNEL_IMAGE, "tunnel", "--no-autoupdate", "--config",
                                "/etc/cloudflared/config.yml", "run"])
        self.assertIn("@sha256:", factory.TUNNEL_IMAGE)
        self.assertEqual(self.calls("start", "fac-tunnel"), [["start", "fac-tunnel"]])
        for args, env in self.fake.calls:
            self.assertNotIn("-p", args)
            self.assertNotIn("--publish", args)
            self.assertFalse(any(x in ("host", "--net=host", "--network=host") for x in args))
            self.assertEqual(env, {})
        self.assertIn(factory.TUNNEL_NET, self.fake.nets)

    def test_gates_of_connected_companies_join_the_tunnel_network(self):
        tunnel_company("dev", "dev.com", auth={"provider": "dev", "allowed_emails": ["o@example.com"]})
        self.fake.routes["beta.com"] = (1, "ERR no")
        self.fake.network_connect["fac-acme-gate"] = (1, "Error response from daemon: endpoint with name fac-acme-gate already exists in network fac-tunnel-net")
        self.up(1)
        self.assertEqual([a[3] for a in self.calls("network", "connect")], ["fac-acme-gate"])  # not beta (failed), not dev

    def test_a_gate_that_cannot_join_the_network_is_a_failure_a_missing_gate_is_not(self):
        self.fake.network_connect["fac-acme-gate"] = (1, "Error response from daemon: No such container: fac-acme-gate")
        self.fake.network_connect["fac-beta-gate"] = (1, "Error response from daemon: network is busy")
        output = self.up(1)
        self.assertRegex(output, r"beta.*busy")
        self.assertNotRegex(output, r"acme\.com.*busy")

    def test_second_run_without_a_change_touches_nothing(self):
        self.up()
        before = len(self.fake.calls)
        output = self.up()
        later = [a for a, _ in self.fake.calls[before:]]
        self.assertEqual([a for a in later if a[0] in ("create", "run", "rm", "start", "cp")], [])  # nothing created, copied, started or removed
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com"])  # still only the first run's routes
        self.assertIn("already connected", output)
        self.assertIn("left alone", output)
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 1)
        print("  second run: no route, no new container, tunnel left alone")

    def test_a_new_company_is_routed_alone_and_the_container_is_recreated(self):
        self.up()
        tunnel_company("cora", "cora.com")
        self.up()
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com", "cora.com"])
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 2)
        self.assertEqual(self.hosts(), ["acme.com", "beta.com", "cora.com"])

    def test_a_removed_company_drops_out(self):
        self.up()
        shutil.rmtree(TEMP / "clients/beta")
        self.up()
        self.assertEqual(self.hosts(), ["acme.com"])
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 2)
        self.assertEqual(self.fake.routed(), ["acme.com", "beta.com"])

    def test_a_company_that_turned_into_a_dev_login_is_taken_out(self):
        self.up()
        tunnel_company("beta", "beta.com", auth={"provider": "dev", "allowed_emails": ["o@example.com"]})
        output = self.up()
        self.assertEqual(self.hosts(), ["acme.com"])
        self.assertRegex(output, r"beta\s+beta\.com\s+not public")

    def test_changed_credentials_or_image_recreate_the_container(self):
        self.up()
        (self.cf / "tunnel.json").write_text(json.dumps({"TunnelID": TUNNEL_ID, "TunnelSecret": "other"}), encoding="utf-8")
        self.up()
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 2)
        with mock.patch.object(factory, "TUNNEL_IMAGE", factory.TUNNEL_IMAGE + "x"):
            self.up()
        self.assertEqual(len(self.calls("create", "--name", factory.TUNNEL)), 3)

    def test_secrets_never_reach_an_argument_an_environment_or_the_output(self):
        output = self.up()
        output += self.up()
        output += cli("tunnel", "status")[1]
        for args, env in self.fake.calls:
            for secret in ("CERT-DoNotPrint-91", TUNNEL_SECRET):
                self.assertFalse(any(secret in x for x in args), args[:3])
                self.assertFalse(any(secret in v for v in env.values()))
        for secret in ("CERT-DoNotPrint-91", TUNNEL_SECRET):
            self.assertNotIn(secret, output)
            self.assertNotIn(secret, (self.cf / "config.yml").read_text(encoding="utf-8"))
        audit = (TEMP / "data/audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("DoNotPrint", audit)

    def test_cloudflared_text_that_looks_like_a_secret_is_cut_out(self):
        self.fake.routes["acme.com"] = (1, "ERR cannot read " + "A" * 80)
        output = self.up(1)
        self.assertNotIn("A" * 40, output)

    def test_the_setup_container_is_removed_when_a_step_fails(self):
        for label, fail, answer in (("create refused", None, (1, "failed to create tunnel: bad cert")), ("cp in", {"cp": (1, b"boom")}, None)):
            with self.subTest(label):
                self.setUp()
                self.fake.create_answer = answer
                self.fake.fail = fail or {}
                code, output = cli("tunnel", "up")
                self.assertEqual(code, 2, output)
                self.assertNotIn(factory.TUNNEL_SETUP, self.fake.have)
                self.assertEqual(self.calls("rm", "-fv", factory.TUNNEL_SETUP)[-1], ["rm", "-fv", factory.TUNNEL_SETUP])
                self.assertFalse((self.cf / "tunnel.json").exists())
                if answer:
                    self.assertIn("failed to create tunnel: bad cert", output)

    def test_a_tunnel_json_that_cannot_be_read_back_is_refused_and_the_container_removed(self):
        self.fake.write_json = False  # the command succeeds but no credentials file appears
        code, output = cli("tunnel", "up")
        self.assertEqual(code, 2, output)
        self.assertIn("could not be read", output)
        self.assertNotIn(factory.TUNNEL_SETUP, self.fake.have)
        self.assertFalse((self.cf / "tunnel.json").exists())

    def test_a_failing_route_container_is_removed_too(self):
        self.fake.routes["acme.com"] = (1, "ERR no")
        self.up(1)
        self.assertNotIn(factory.TUNNEL_SETUP, self.fake.have)
        self.assertEqual(self.calls("rm", "-fv", factory.TUNNEL_SETUP)[-1], ["rm", "-fv", factory.TUNNEL_SETUP])

    def test_docker_unreachable_is_refused(self):
        self.fake.fail = {"ps": (1, b"Cannot connect to the Docker daemon at ssh://x")}
        self.refused("docker down", "tunnel", "status", why="docker")

    def test_status_in_plain_words(self):
        code, output = cli("tunnel", "status")
        self.assertEqual(code, 0, output)
        self.assertIn("given", output)
        self.assertIn("not created", output)
        self.up()
        code, output = cli("tunnel", "status")
        self.assertEqual(code, 0, output)
        self.assertIn("running", output)
        self.assertIn("acme.com", output)
        self.assertIn("beta.com", output)
        self.assertEqual(factory.tunnel_state(TEMP), {"cert": True, "created": True, "running": True, "hosts": ["acme.com", "beta.com"]})
        self.fake.state[factory.TUNNEL] = "exited"
        code, output = cli("tunnel", "status")
        self.assertEqual(code, 1, output)
        self.assertIn("not running", output)
        self.assertIn("tunnel up", output)
        (self.cf / "cert.pem").unlink()
        self.assertIn("tunnel login", cli("tunnel", "status")[1])

    def test_status_is_not_audited_and_up_is_counted_without_secrets(self):
        cli("tunnel", "status")
        self.assertFalse((TEMP / "data/audit.jsonl").exists())
        self.fake.routes["beta.com"] = (1, "ERR no")
        self.up(1)
        (event,) = [e for e in factory.read_audit(TEMP) if e["command"] == "tunnel"]
        self.assertEqual((event["outcome"], event["summary"]), ("failed", "up"))
        self.fake.routes.clear()
        self.up()
        self.assertEqual([e["summary"] for e in factory.read_audit(TEMP) if e["command"] == "tunnel"][-1], "up: 2 connected, 0 not connected")

    def test_start_joins_the_gate_to_the_tunnel_network_only_when_it_exists(self):
        os.environ["ACME_API_KEY"] = SECRET
        self.addCleanup(os.environ.pop, "ACME_API_KEY", None)
        self.assertEqual(cli("generate", "acme")[0], 0)
        code, output = cli("start", "acme")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls("network", "connect", factory.TUNNEL_NET), [])
        self.fake.nets.add(factory.TUNNEL_NET)
        code, output = cli("restart", "acme")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.calls("network", "connect", factory.TUNNEL_NET), [["network", "connect", factory.TUNNEL_NET, "fac-acme-gate"]])
        order = [" ".join(a[:3]) for a, _ in self.fake.calls]
        self.assertLess(order.index(f"network connect {factory.TUNNEL_NET}"), len(order) - 1 - order[::-1].index("start fac-acme-gate"))

    def test_a_connected_company_restarted_with_the_test_login_leaves_the_tunnel(self):
        """The tunnel still has its address until the next `tunnel up`, and the test login trusts a plain header."""
        os.environ["BETA_API_KEY"] = SECRET
        self.addCleanup(os.environ.pop, "BETA_API_KEY", None)
        self.up()
        before = len(self.calls("network", "connect", factory.TUNNEL_NET))
        tunnel_company("beta", "beta.com", auth={"provider": "dev", "allowed_emails": ["o@example.com"]})
        self.assertEqual(cli("generate", "beta")[0], 0)
        code, output = cli("restart", "beta")
        self.assertEqual(code, 0, output)
        self.assertIn("beta.com", self.hosts())  # nobody ran `tunnel up`
        self.assertEqual(len(self.calls("network", "connect", factory.TUNNEL_NET)), before)

    def test_next_steps_and_remove_client_speak_about_the_tunnel(self):
        steps = "\n".join(factory.next_steps(factory.load(TEMP, "acme"), 3200))
        self.assertIn("uv run factory.py tunnel up", steps)
        self.assertIn("HTTP Host Header to acme.com (SETUP.md C.3)", steps)  # the by-hand way stays as the alternative
        self.fake.have.clear()
        code, output = cli("remove-client", "acme", "--confirm", "acme")
        self.assertEqual(code, 0, output)
        self.assertIn("DNS record", output)
        self.assertIn("tunnel up", output)
        self.assertEqual(self.calls("create"), [])  # it runs nothing about the tunnel by itself


if __name__ == "__main__":
    unittest.main(verbosity=2)
