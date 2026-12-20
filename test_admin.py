# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["aiohttp==3.14.5", "pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""uv run test_admin.py   (no Docker, no network: factory.docker and the gateway are fakes from test_factory.py)"""
import asyncio
import contextlib
import copy
import html
import io
import os
import re
import shutil
import threading
import unittest
from unittest import mock

import yaml
from aiohttp import FormData
from aiohttp.test_utils import TestClient, TestServer

import admin
import factory
import invites
from test_factory import GOOD, FakeDocker, FakeGateway

TEMP = factory.ROOT / "data" / "test_admin"  # git-ignored
TOKEN = "tok-" + "x" * 40
MODEL_SECRET, GW_SECRET, CLERK_SECRET = "sk-test-DoNotPrint-8f3a", "gw-DoNotPrint-4411", "sk_test_ClerkDoNotPrint9"
ENV_NAMES = ("FACTORY_DOCKER_HOST", "SAMPLE_API_KEY", "CLERK_SECRET_SAMPLE", "FACTORY_ALLOW_DEV_AUTH", "GATEWAY_ANTHROPIC_KEY", "CLERK_SECRET_KEY",
             "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY")
HEAD = {"Origin": admin.ORIGIN}
LOGIN = r"docker run --rm -v C:\fac\data\cloudflare:/home/nonroot/.cloudflared cloudflare/cloudflared:2026.12.2 tunnel login"


def client_yml(cid="sample", **changes):
    cfg = copy.deepcopy(GOOD)
    cfg.update(id=cid, hostname=f"{cid}.example")
    cfg["auth"] = {"provider": "dev", "allowed_emails": ["owner@example.com"]}
    cfg["ai"] = {"connector": "gateway", "model": "anthropic/claude-x", "monthly_budget": 25}
    for dotted, value in changes.items():
        *parents, key = dotted.split("__")
        node = cfg
        for parent in parents:
            node = node[parent]
        node.pop(key, None) if value is None else node.update({key: value})
    path = TEMP / "clients" / cid / "client.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return path


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        shutil.rmtree(TEMP, ignore_errors=True)
        for name in ENV_NAMES:
            os.environ.pop(name, None)
        os.environ["FACTORY_ALLOW_DEV_AUTH"] = "1"
        (TEMP / "gate").mkdir(parents=True)
        (TEMP / "gate/Dockerfile").write_text("FROM scratch\n")
        (TEMP / ".env").write_text(f"SAMPLE_API_KEY={MODEL_SECRET}\nGATEWAY_ANTHROPIC_KEY={GW_SECRET}\nCLERK_SECRET_SAMPLE={CLERK_SECRET}\n")
        self.fake, self.gw = FakeDocker(), FakeGateway()
        self.fake.nets.add(factory.GATEWAY_NET)

        @contextlib.contextmanager
        def gateway_api(root):
            yield self.gw
        # factory.tunnel_* may not exist yet (built at the same time): create=True. The default is "allowed, nothing connected, container running".
        self.tunnel = {"cert": True, "created": True, "running": True, "hosts": []}
        self.t_state = mock.patch.object(factory, "tunnel_state", create=True, side_effect=lambda root: dict(self.tunnel))
        self.t_up = mock.patch.object(factory, "tunnel_up", create=True, side_effect=lambda root: print("shop.agency.com: connected") or 0)
        self.t_login = mock.patch.object(factory, "tunnel_login", create=True, side_effect=lambda root: LOGIN)
        self.t_state, self.t_up, self.t_login = (m.start() for m in (self.t_state, self.t_up, self.t_login))
        self.addCleanup(mock.patch.stopall)
        for patcher in (mock.patch.object(factory, "docker", self.fake), mock.patch.object(factory, "gateway_api", gateway_api)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: [os.environ.pop(n, None) for n in ENV_NAMES])
        self.addCleanup(shutil.rmtree, TEMP, True)
        self.path = client_yml()
        self.server = TestServer(admin.make_app(TEMP, TOKEN))
        self.client = TestClient(self.server, headers={"Host": admin.NETLOC})
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    async def login(self):
        r = await self.client.get(f"/?t={TOKEN}", allow_redirects=False)
        self.assertEqual(r.status, 303)

    async def get(self, path, status=200):
        r = await self.client.get(path)
        text = html.unescape(await r.text())
        self.assertEqual(r.status, status, text[:300])
        return text

    async def csrf(self, path="/new"):
        match = re.search(r'name="csrf" value="([^"]+)"', await self.get(path))
        return match.group(1)

    async def post(self, path, data, csrf_from="/new", status=200, **kw):
        data = {"csrf": await self.csrf(csrf_from), **data}
        r = await self.client.post(path, data=data, headers=HEAD, **kw)
        text = html.unescape(await r.text())
        self.assertEqual(r.status, status, text[:400])
        return text

    def changes(self):
        """docker calls that change something (reads such as ps and inspect do not count)"""
        return [a for a, _ in self.fake.calls if a[0] in ("start", "stop", "rm", "cp", "create", "run", "pause", "unpause", "build", "network", "volume")
                and a[:2] not in (["network", "inspect"], ["volume", "inspect"])]

    def cfg(self):
        return factory.load(TEMP, "sample")


NEW = {"app": "hermes", "id": "acme", "name": "Acme Ltd", "contact": "help@agency.example", "hostname": "acme.example", "auth": "dev", "connector": "gateway",
       "model": "anthropic/claude-x", "monthly_budget": "20", "people": "ann@acme.example\nbob@acme.example"}


class Security(Base):
    async def test_token_cookie_flow(self):
        self.assertEqual((await self.client.get("/")).status, 403)  # no cookie
        self.assertEqual((await self.client.get("/?t=wrong")).status, 403)
        r = await self.client.get(f"/?t={TOKEN}", allow_redirects=False)
        self.assertEqual((r.status, r.headers["Location"]), (303, "/"))  # the token is dropped from the address
        cookie = r.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn(TOKEN, cookie)
        self.assertEqual((await self.client.get("/")).status, 200)
        self.assertEqual((await self.client.get(f"/?t={TOKEN}")).status, 403)  # the printed address works once
        self.assertIn("default-src 'self'", (await self.client.get("/")).headers["Content-Security-Policy"])
        # seen in a real browser: with no-referrer every form arrives with "Origin: null" and is refused
        self.assertEqual((await self.client.get("/")).headers["Referrer-Policy"], "same-origin")

    async def test_every_page_needs_the_cookie(self):
        for path in ("/", "/new", "/gateway", "/addresses", "/c/sample", "/job/x"):
            self.assertEqual((await self.client.get(path)).status, 403, path)
        r = await self.client.post("/c/sample/do/stop", data={"csrf": "x"}, headers=HEAD)
        self.assertEqual(r.status, 403)

    async def test_post_needs_csrf_and_the_right_origin(self):
        await self.login()
        token = await self.csrf()
        for label, data, headers in (("no csrf", {}, HEAD), ("wrong csrf", {"csrf": "nope"}, HEAD),
                                     ("foreign origin", {"csrf": token}, {"Origin": "http://evil.example"}),
                                     ("same host other port", {"csrf": token}, {"Origin": "http://127.0.0.1:3101"}),
                                     ("no origin", {"csrf": token}, {})):
            r = await self.client.post("/c/sample/do/stop", data=data, headers=headers)
            self.assertEqual(r.status, 403, label)
        self.assertEqual(self.changes(), [], "nothing reached docker")

    async def test_wrong_host_is_refused_even_with_the_cookie(self):
        await self.login()
        for host in ("evil.example:3100", "127.0.0.1", "localhost:3100", "127.0.0.1:3101"):
            r = await self.client.get("/", headers={"Host": host})
            self.assertEqual(r.status, 421, host)

    def test_serves_only_on_127_0_0_1_3100(self):
        for host, port in (("0.0.0.0", 3100), ("127.0.0.1", 8080), ("localhost", 3100), ("", 3100)):
            with self.assertRaises(SystemExit):
                admin.serve(host, port)


class Pages(Base):
    async def test_pages_are_accessible_and_show_no_secret(self):
        await self.login()
        pages = {p: await self.get(p) for p in ("/", "/new", "/gateway", "/addresses", "/c/sample")}
        for path, text in pages.items():
            self.assertIn('<html lang="en">', text, path)
            self.assertIn('class="skip" href="#main"', text, path)
            self.assertIn('id="main"', text, path)
            self.assertIn("prefers-color-scheme:dark", text, path)
            self.assertIn("width=device-width", text, path)
            self.assertIn(":focus-visible", text, path)
            self.assertNotRegex(text, r"<(script|link|img)\b", path)  # no JS (only job pages load /app.js), no external assets
            for tag in re.findall(r'<(?:input|select|textarea)\b[^>]*>', text):
                if 'type="hidden"' in tag:
                    continue
                self.assertRegex(text, rf'<label[^>]*for="{re.search(r"id=.([a-z_]+)", tag).group(1)}"', f"{path}: no label for {tag}")
            for tag in re.findall(r"<th\b[^>]*>", text):
                self.assertRegex(tag, r'scope="(col|row)"', path)
            for secret in (MODEL_SECRET, GW_SECRET, CLERK_SECRET):
                self.assertNotIn(secret, text, path)
        self.assertIn("sample", pages["/"])
        self.assertIn("GATEWAY_ANTHROPIC_KEY", pages["/gateway"])  # the name, as present
        self.assertRegex(pages["/gateway"], r"GATEWAY_ANTHROPIC_KEY</td><td>present")
        self.assertRegex(pages["/gateway"], r"GATEWAY_OPENAI_KEY</td><td>missing")
        self.assertIn("Not available yet", pages["/c/sample"]) if "features" not in factory.SCHEMA["properties"] else None

    async def test_errors_use_role_alert_and_results_role_status(self):
        await self.login()
        text = await self.post("/new", {**NEW, "id": "Bad Id"}, status=422)
        self.assertIn('role="alert"', text)
        text = await self.post("/c/sample/do/stop", {}, "/c/sample")
        self.assertIn('role="status"', text)
        self.assertIn("Finished", text)

    async def test_dev_sign_in_is_hidden_unless_allowed(self):
        await self.login()
        self.assertIn('value="dev"', await self.get("/new"))
        os.environ.pop("FACTORY_ALLOW_DEV_AUTH")
        self.assertNotIn('value="dev"', await self.get("/new"))
        text = await self.post("/new", NEW, status=422)  # and refused server-side
        self.assertIn("Choose how staff sign in", text)
        self.assertFalse((TEMP / "clients/acme").exists())


class NewCompany(Base):
    async def test_form_creates_a_valid_client_and_starts_it(self):
        await self.login()
        text = await self.post("/new", NEW)  # follows the redirect to the result page
        self.assertIn("Finished", text)
        self.assertIn("acme listening on the docker host", text)
        cfg = factory.load(TEMP, "acme")
        self.assertEqual((cfg["name"], cfg["ai"]["connector"], cfg["ai"]["monthly_budget"], cfg["settings"]["contact"]),
                         ("Acme Ltd", "gateway", 20, "help@agency.example"))
        self.assertEqual(cfg["auth"]["allowed_emails"], ["ann@acme.example", "bob@acme.example"])
        self.assertTrue(any(a[:2] == ["start", "fac-acme-gate"] for a, _ in self.fake.calls))
        self.assertIn("acme", await self.get("/"))

    async def test_an_unfinished_company_is_resumed_from_the_same_form_and_a_finished_one_is_not(self):
        await self.login()
        self.fake.fail["start"] = (1, b"boom")  # the files are written, then starting fails: the creating marker stays
        text = await self.post("/new", NEW)
        self.assertIn("client.yml is kept", text)
        marker = factory.client_dir(TEMP, "acme") / "creating"
        self.assertTrue(marker.is_file())
        yml = (TEMP / "clients/acme/client.yml").read_bytes()
        text = await self.post("/new", {**NEW, "name": "Acme Two"}, status=422)  # other answers: refused, nothing touched
        self.assertIn("settings differ", text)
        self.assertEqual((TEMP / "clients/acme/client.yml").read_bytes(), yml)
        self.fake.fail = {}
        text = await self.post("/new", NEW)  # the same answers: resumed
        self.assertIn("Finished", text)
        self.assertIn("resuming", text)
        self.assertFalse(marker.exists())
        self.assertTrue(any(a[:2] == ["start", "fac-acme-gate"] for a, _ in self.fake.calls))
        text = await self.post("/new", NEW, status=422)  # finished: the id is taken
        self.assertIn("already exists", text)

    async def test_non_finite_budgets_are_refused_in_the_form(self):
        await self.login()
        for value in ("inf", "nan", "-inf", "Infinity"):
            text = await self.post("/new", {**NEW, "monthly_budget": value}, status=422)
            self.assertIn("finite", text, value)
            self.assertFalse((TEMP / "clients/acme").exists(), value)

    async def test_wrong_input_shows_the_reason_and_writes_nothing(self):
        await self.login()
        for label, change, why in (("bad id", {"id": "Bad Id!"}, "short id"),
                                   ("existing id", {"id": "sample"}, "already exists"),
                                   ("bad email", {"people": "ann@acme.example\nnot-an-email"}, "line 2"),
                                   ("no people", {"people": ""}, "at least one email"),
                                   ("budget 0 for the gateway", {"monthly_budget": "0"}, "monthly_budget is required"),
                                   ("no budget for the gateway", {"monthly_budget": ""}, "monthly_budget is required"),
                                   ("budget not a number", {"monthly_budget": "lots"}, "must be a number"),
                                   ("gateway model without a provider", {"model": "claude-x"}, "<provider>/<model>"),
                                   ("key ref with the gateway", {"key_ref": "SAMPLE_API_KEY"}, "key_ref is not used"),
                                   ("no key ref off the gateway", {"connector": "anthropic", "monthly_budget": ""}, "key_ref is required"),
                                   ("pasted key as key name", {"connector": "anthropic", "key_ref": MODEL_SECRET}, "ai.key_ref")):
            before = sorted(p.name for p in (TEMP / "clients").iterdir())
            data = {**NEW, "id": "wrong" if change.get("id") is None else change["id"], **change}
            text = await self.post("/new", data, status=422)
            self.assertIn('role="alert"', text, label)
            self.assertIn(why, text, label)
            self.assertNotIn(MODEL_SECRET, text, label)
            self.assertEqual(sorted(p.name for p in (TEMP / "clients").iterdir()), before, label)
            self.assertFalse((TEMP / "clients/wrong").exists(), label)
            self.assertEqual(self.changes(), [], label)
            self.assertIn('value="' + data["name"] + '"', text)  # what was typed is kept


class People(Base):
    async def test_bad_line_changes_nothing(self):
        await self.login()
        before = self.path.read_bytes()
        text = await self.post("/c/sample/people/add", {"people": "ok@example.com\nbroken line\nfine@example.com, nope"}, "/c/sample", status=422)
        self.assertIn("line 2", text)
        self.assertIn("line 3", text)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.changes(), [])

    async def test_bulk_add_csv_upload_and_remove(self):
        await self.login()
        form = FormData()
        form.add_field("csrf", await self.csrf("/c/sample"))
        form.add_field("file", b"name,email\nAnn,ann@example.com\nBob,bob@example.com\nOwner,owner@example.com\n", filename="p.csv", content_type="text/csv")
        r = await self.client.post("/c/sample/people/add", data=form, headers=HEAD)
        text = await r.text()
        self.assertEqual(r.status, 200, text)
        self.assertIn("already allowed, skipped: owner@example.com", text)
        self.assertEqual(self.cfg()["auth"]["allowed_emails"], ["owner@example.com", "ann@example.com", "bob@example.com"])
        self.assertIn("Remove ann@example.com", await self.get("/c/sample"))
        await self.post("/c/sample/people/remove", {"value": "ann@example.com"}, "/c/sample")
        self.assertEqual(self.cfg()["auth"]["allowed_emails"], ["owner@example.com", "bob@example.com"])
        await self.post("/c/sample/people/remove", {"value": "bob@example.com"}, "/c/sample")
        text = await self.post("/c/sample/people/remove", {"value": "owner@example.com"}, "/c/sample")  # the last one
        self.assertIn("lock everyone out", text)
        self.assertEqual(self.cfg()["auth"]["allowed_emails"], ["owner@example.com"])

    async def test_clerk_invitations_use_the_key_without_showing_it(self):
        client_yml(auth={"provider": "clerk", "allowed_emails": ["owner@example.com"],
                         "clerk": {"publishable_key": "pk_test_x", "secret_key_ref": "CLERK_SECRET_SAMPLE"}})
        await self.login()
        text = await self.get("/c/sample")
        self.assertIn("Clerk invitation", text)
        with mock.patch.object(invites, "invite", return_value=[("new@example.com", "invited")]) as sent:
            text = await self.post("/c/sample/people/add", {"people": "new@example.com", "invite": "1"}, "/c/sample")
        self.assertEqual(sent.call_args.args, (CLERK_SECRET, ["new@example.com"], "https://sample.example/__gate/sign-in"))  # as on the command line
        self.assertIn("new@example.com: invited", text)
        self.assertNotIn(CLERK_SECRET, text)
        with mock.patch.object(invites, "invite") as sent:  # box not ticked
            await self.post("/c/sample/people/add", {"people": "other@example.com"}, "/c/sample")
        sent.assert_not_called()

    async def test_a_key_that_cannot_invite_refuses_before_anybody_is_added(self):
        client_yml(auth={"provider": "clerk", "allowed_emails": ["owner@example.com"],
                         "clerk": {"publishable_key": "pk_test_x", "secret_key_ref": "CLERK_SECRET_SAMPLE"}})
        (TEMP / ".env").write_text("CLERK_SECRET_SAMPLE=sk_live_NotADevKey\n")
        await self.login()
        before = self.path.read_bytes()
        with mock.patch.object(invites, "invite") as sent:
            text = await self.post("/c/sample/people/add", {"people": "new@example.com", "invite": "1"}, "/c/sample")
        self.assertIn("must hold a Clerk development key", text)
        sent.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)  # nobody was added
        self.assertEqual(audit_lines()[-1]["outcome"], "refused")

    async def test_an_upload_over_a_million_bytes_is_refused_not_cut(self):
        await self.login()
        before = self.path.read_bytes()
        for size, ok in ((1_000_001, False), (1_000_000, True)):
            form = FormData()
            form.add_field("csrf", await self.csrf("/c/sample"))
            form.add_field("file", b"new@example.com\n" + b"#" * (size - 16), filename="p.csv", content_type="text/csv")
            r = await self.client.post("/c/sample/people/add", data=form, headers=HEAD)
            text = html.unescape(await r.text())
            if ok:  # the limit is exact: this one is read whole (its lines are judged as usual)
                self.assertNotIn("larger than 1,000,000 bytes", text)
            else:
                self.assertEqual(r.status, 422, text[:300])
                self.assertIn("larger than 1,000,000 bytes", text)
                self.assertEqual(self.path.read_bytes(), before)
                self.assertEqual(audit_lines()[-1]["outcome"], "refused")

    async def test_removing_a_name_that_is_not_listed_never_puts_it_in_the_audit(self):
        await self.login()
        junk = "Not-There-" + "z" * 300
        text = await self.post("/c/sample/people/remove", {"value": junk}, "/c/sample", status=422)
        self.assertIn("nothing was removed", text)
        raw = (TEMP / "data" / "audit.jsonl").read_text()
        self.assertNotIn("Not-There", raw)
        self.assertEqual([(x["command"], x["outcome"]) for x in audit_lines()], [("allow-remove", "refused")])


class Actions(Base):
    async def test_start_restart_stop_backup_check_welcome(self):
        await self.login()
        for action, expect in (("start", "listening on the docker host"), ("stop", "stopped"), ("welcome", "Welcome to your team"),
                               ("restart", "listening on the docker host")):
            if action == "welcome":
                client_yml(auth={"provider": "cloudflare-access", "allowed_emails": ["owner@example.com"],
                                 "cloudflare": {"team_domain": "https://t.cloudflareaccess.com", "aud": "a"}})
            text = await self.post(f"/c/sample/do/{action}", {}, "/c/sample")
            self.assertIn("Finished", text, action)
            self.assertIn(expect, text, action)
        self.assertRegex(await self.post("/c/sample/do/welcome", {}, "/c/sample"), r"<textarea[^>]*readonly[^>]*>Welcome to your team")
        for action in ("backup", "check"):  # backup has nothing to save yet; check cannot reach the network: both are explained, not hidden
            text = await self.post(f"/c/sample/do/{action}", {}, "/c/sample")
            self.assertRegex(text, r'role="(alert|status)"', action)
        self.assertEqual((await self.client.post("/c/sample/do/explode", data={"csrf": await self.csrf("/c/sample")}, headers=HEAD)).status, 404)

    async def test_one_action_at_a_time(self):
        await self.login()
        token = await self.csrf("/c/sample")
        self.assertTrue(admin.ACTION_LOCK.acquire(blocking=False))
        try:
            r = await self.client.post("/c/sample/do/stop", data={"csrf": token}, headers=HEAD)
            self.assertEqual(r.status, 409)
            self.assertIn("Another action is still running", await r.text())
        finally:
            admin.ACTION_LOCK.release()
        self.assertEqual(self.changes(), [])

    async def test_remove_needs_the_typed_id(self):
        await self.login()
        for typed in ("", "samp", "SAMPLE", "other"):
            text = await self.post("/c/sample/do/remove", {"confirm": typed}, "/c/sample", status=422)
            self.assertIn("type its id", text)
        self.assertTrue(self.path.is_file())
        self.assertEqual(self.changes(), [])
        text = await self.post("/c/sample/do/remove", {"confirm": "sample"}, "/c/sample")
        self.assertIn("removed sample", text)
        self.assertFalse(self.path.exists())

    async def test_gateway_page_actions(self):
        await self.login()
        text = await self.post("/gateway/status", {}, "/gateway")
        self.assertIn("gateway:", text)
        self.assertNotIn(GW_SECRET, text)
        self.assertEqual((await self.client.post("/gateway/destroy", data={"csrf": await self.csrf("/gateway")}, headers=HEAD)).status, 404)


class Settings(Base):
    def schema(self, **extra):
        schema = copy.deepcopy(factory.SCHEMA)
        schema["properties"]["settings"]["properties"]["lockdown"] = {"type": "boolean"}
        schema["properties"]["features"] = factory.obj([], **{n: {"type": "boolean"} for n in admin.FEATURE_NAMES})
        schema["properties"]["custom"] = factory.obj([], company={"type": "object", "additionalProperties": {"type": "string"}},
                                                     people={"type": "object", "additionalProperties": {"type": "object", "additionalProperties": {"type": "string"}}})
        return schema

    async def test_model_and_budget_validated_like_load(self):
        await self.login()
        text = await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": "40"}, "/c/sample")
        self.assertIn("Saved", text)
        self.assertEqual((self.cfg()["ai"]["model"], self.cfg()["ai"]["monthly_budget"]), ("openai/gpt-x", 40))
        before = self.path.read_bytes()
        for model, budget, why in (("gpt-x", "40", "<provider>/<model>"), ("openai/gpt-x", "0", "monthly_budget is required"), ("openai/gpt-x", "abc", "must be a number")):
            text = await self.post("/c/sample/ai", {"ai_model": model, "ai_budget": budget}, "/c/sample", status=422)
            self.assertIn(why, text)
            self.assertIn('role="alert"', text)
            self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse([p for p in self.path.parent.iterdir() if p.name != "client.yml"], "no temp file left behind")
        for budget in ("inf", "nan", "Infinity"):
            text = await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": budget}, "/c/sample", status=422)
            self.assertIn("finite", text, budget)
            self.assertEqual(self.path.read_bytes(), before)

    async def test_a_command_line_change_between_the_forms_load_and_save_is_not_reverted(self):
        client_yml(auth={"provider": "dev", "allowed_emails": ["owner@example.com", "ann@example.com"]})
        await self.login()
        real, outcome = factory.load, []

        def load(root, cid):
            cfg = real(root, cid)  # the form has its copy now ...
            if not outcome:
                outcome.append("pending")

                def cli_remove():  # ... and a command line removes ann from another thread
                    try:
                        factory.allow(TEMP, "sample", "remove", ["ann@example.com"])
                        outcome[0] = "ok"
                    except factory.Refused as error:
                        outcome[0] = str(error)
                thread = threading.Thread(target=cli_remove)
                thread.start()
                thread.join()
            return cfg

        data = {"csrf": await self.csrf("/c/sample"), "ai_model": "openai/gpt-x", "ai_budget": "40"}
        with mock.patch.object(factory, "load", load):  # armed only now: the page loads above did not count
            r = await self.client.post("/c/sample/ai", data=data, headers=HEAD)
        self.assertIn(r.status, (200, 422))
        emails = self.cfg()["auth"]["allowed_emails"]
        self.assertNotEqual(outcome, ["pending"])
        if outcome[0] == "ok":
            self.assertNotIn("ann@example.com", emails)  # the removal stands: the save did not bring ann back
        else:
            self.assertIn("is busy", outcome[0])
            self.assertIn("ann@example.com", emails)
        self.assertEqual(self.cfg()["ai"]["model"], "openai/gpt-x")

    async def test_features_section_follows_the_schema(self):
        await self.login()
        props = {k: v for k, v in factory.SCHEMA["properties"].items() if k not in ("features", "custom")}
        settings = factory.SCHEMA["properties"]["settings"]
        props["settings"] = {**settings, "properties": {k: v for k, v in settings["properties"].items() if k != "lockdown"}}
        with mock.patch.object(factory, "SCHEMA", {**factory.SCHEMA, "properties": props}):
            self.assertIn("Not available yet", await self.get("/c/sample"))
        with mock.patch.object(factory, "SCHEMA", self.schema()):
            text = await self.get("/c/sample")
            self.assertNotIn("Not available yet", text)
            for name in admin.FEATURE_NAMES:
                self.assertIn(f'id="feat_{name}"', text)
            self.assertIn('id="lockdown"', text)
            data = {"lockdown": "on", "feat_terminal": "off", "feat_web": "on"}
            self.assertIn("Saved", await self.post("/c/sample/settings", {"group": "access", **data}, "/c/sample"))
            data = {"custom_company": "tone = formal\nregion = UK", "custom_people": "Owner@Example.com | role = manager"}
            self.assertIn("Saved", await self.post("/c/sample/settings", {"group": "custom", **data}, "/c/sample"))
            cfg = self.cfg()
            self.assertEqual((cfg["settings"]["lockdown"], cfg["features"], cfg["custom"]),
                             (True, {"terminal": False, "web": True}, {"company": {"tone": "formal", "region": "UK"},
                                                                       "people": {"owner@example.com": {"role": "manager"}}}))
            self.assertIn("tone = formal", await self.get("/c/sample"))  # shown again as typed
            before = self.path.read_bytes()
            text = await self.post("/c/sample/settings", {"group": "custom", "custom_company": "no equals sign"}, "/c/sample", status=422)
            self.assertIn("line 1", text)
            self.assertEqual(self.path.read_bytes(), before)
            with mock.patch.object(factory, "SCHEMA", {**self.schema(), "properties": {**self.schema()["properties"], "features": factory.obj([], terminal={"type": "string"})}}):
                text = await self.post("/c/sample/settings", {"group": "access", "feat_terminal": "on"}, "/c/sample", status=422)
            self.assertIn("features.terminal", text)  # the schema's own problem, shown; old file kept
            self.assertEqual(self.path.read_bytes(), before)
            await self.post("/c/sample/settings", {"group": "access"}, "/c/sample")  # all standard again: keys removed
            self.assertNotIn("features", self.cfg())
            self.assertEqual(self.cfg()["custom"]["company"]["region"], "UK")  # the other form's keys are not touched
            await self.post("/c/sample/settings", {"group": "custom"}, "/c/sample")
            self.assertNotIn("custom", self.cfg())
            await self.post("/c/sample/settings", {}, "/c/sample", status=422)  # no group: nothing to save


def audit_lines():
    return factory.read_audit(TEMP, None, 1000)


def preset_file(name, text):
    (TEMP / "presets").mkdir(exist_ok=True)
    (TEMP / "presets" / f"{name}.yml").write_text(text, encoding="utf-8")


def backup_file(cid, stamp, size=10):
    folder = TEMP / "data" / "backups"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{cid}-{stamp}.tar.gz").write_bytes(b"x" * size)


class Presets(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        preset_file("support", "tone: Calm and careful.\nfeatures: {terminal: false, web: false}\nmodel: anthropic/preset-model\nmonthly_budget: 15\n")
        preset_file("broken", "tone: 5\nsurprise: 1\n")
        await self.login()

    async def test_form_lists_presets_with_tone_and_switched_off_features(self):
        text = await self.get("/new")
        self.assertRegex(text, r'<label[^>]*for="preset"[^>]*>Start from a preset')
        self.assertRegex(text, r'<option value="" selected>None</option>')
        self.assertIn('<option value="support">', text)
        self.assertIn("tone: Calm and careful.", text)
        self.assertIn("switched off: Run commands, Search the web", text)
        self.assertIn("this preset is not valid", text)  # a broken one is shown as such

    async def test_preset_fills_blanks_and_owner_values_win(self):
        data = {**NEW, "preset": "support", "model": "", "monthly_budget": ""}
        self.assertIn("Finished", await self.post("/new", data))
        cfg = factory.load(TEMP, "acme")
        self.assertEqual((cfg["ai"]["model"], cfg["ai"]["monthly_budget"], cfg["settings"]["tone"]), ("anthropic/preset-model", 15, "Calm and careful."))
        self.assertEqual(cfg["features"], {"terminal": False, "web": False})
        data = {**NEW, "id": "beta", "hostname": "beta.example", "preset": "support", "model": "anthropic/mine", "monthly_budget": "99"}
        self.assertIn("Finished", await self.post("/new", data))
        cfg = factory.load(TEMP, "beta")
        self.assertEqual((cfg["ai"]["model"], cfg["ai"]["monthly_budget"], cfg["settings"]["tone"]), ("anthropic/mine", 99, "Calm and careful."))

    async def test_wrong_presets_are_refused_and_nothing_is_written(self):
        for label, preset, why in (("unknown", "nope", "Choose a preset from the list"), ("path trick", "../x", "Choose a preset from the list"),
                                   ("invalid file", "broken", "invalid")):
            text = await self.post("/new", {**NEW, "preset": preset}, status=422)
            self.assertIn('role="alert"', text, label)
            self.assertIn(why, text, label)
            self.assertFalse((TEMP / "clients/acme").exists(), label)
        text = await self.post("/new", {**NEW, "model": ""}, status=422)  # no preset and no model
        self.assertIn("Enter the model", text)
        self.assertEqual(self.changes(), [])
        self.assertEqual([x["outcome"] for x in audit_lines()], ["refused"] * 4)


class Backups(Base):
    async def test_page_lists_newest_first_with_size_and_age(self):
        client_yml("other")
        backup_file("sample", "20261201-100000", 1500)
        backup_file("sample", "20261210-100000", 2_500_000)
        backup_file("other", "20261205-100000")
        await self.login()
        text = await self.get("/backups")
        names = re.findall(r"(\w+-\d{8}-\d{6}\.tar\.gz)", text)
        self.assertEqual(names, ["sample-20261210-100000.tar.gz", "other-20261205-100000.tar.gz", "sample-20261201-100000.tar.gz"])
        self.assertIn("2.5 MB", text)
        self.assertIn("1 KB", text)
        self.assertRegex(text, r"Back up sample now")
        self.assertRegex(text, r'<label[^>]*for="keep"')
        self.assertIn("Last backup: ", await self.get("/c/sample"))
        self.assertIn('href="/backups"', await self.get("/c/sample"))

    async def test_empty_page_and_company_page_say_never(self):
        await self.login()
        text = await self.get("/backups")
        self.assertIn("No backups yet", text)
        self.assertIn("Last backup: never", await self.get("/c/sample"))

    async def test_back_up_now_for_one_company(self):
        await self.login()
        with mock.patch.object(factory, "backup", return_value=TEMP / "x.tar.gz") as made:
            (TEMP / "x.tar.gz").write_bytes(b"12345")
            text = await self.post("/c/sample/do/backup", {"back": "/backups"}, "/backups")
        made.assert_called_once()
        self.assertIn("Finished", text)
        self.assertIn('href="/backups"', text)
        self.assertEqual([(x["who"], x["command"], x["client"], x["outcome"]) for x in audit_lines()], [("admin", "backup", "sample", "ok")])

    async def test_back_up_all_with_and_without_keep(self):
        await self.login()
        with mock.patch.object(factory, "backup_all", return_value=[("sample", TEMP / "a", None)]) as everything:
            text = await self.post("/backups/all", {"keep": "3"}, "/backups")
            everything.assert_called_once_with(TEMP, 3)
            self.assertIn("Finished", text)
            await self.post("/backups/all", {"keep": ""}, "/backups")
            self.assertEqual(everything.call_args.args, (TEMP, None))
        with mock.patch.object(factory, "backup_all", return_value=[("sample", None, "boom"), ("other", TEMP / "a", None)]):
            text = await self.post("/backups/all", {}, "/backups")
            self.assertIn("something needs your attention", text)
        self.assertEqual([x["outcome"] for x in audit_lines()], ["ok", "ok", "failed"])
        self.assertEqual({x["command"] for x in audit_lines()}, {"backup-all"})

    async def test_keep_must_be_a_whole_number_of_one_or_more(self):
        await self.login()
        with mock.patch.object(factory, "backup_all") as everything:
            for bad in ("0", "-1", "2.5", "abc", "1e3", "99999999"):
                text = await self.post("/backups/all", {"keep": bad}, "/backups", status=422)
                self.assertIn('role="alert"', text, bad)
                self.assertIn("whole number, 1 or more", text, bad)
            everything.assert_not_called()
        self.assertEqual([x["outcome"] for x in audit_lines()], ["refused"] * 6)

    async def test_real_backup_all_reports_the_company_that_failed(self):
        await self.login()
        text = await self.post("/backups/all", {"keep": "2"}, "/backups")  # the fake docker has no volume: explained, not hidden
        self.assertIn('role="alert"', text)
        self.assertIn("sample: FAILED", text)


class Health(Base):
    async def test_problems_are_highlighted_and_summarised_in_an_alert(self):
        await self.login()  # the sample has never been backed up and is not locked down
        text = await self.get("/health")
        self.assertRegex(text, r'role="alert"[^>]*>\s*<strong>1 of 1 companies need attention')
        self.assertIn("no backup for 7+ days", text)
        self.assertIn("lock-down off", text)
        self.assertIn('<tr class="problem">', text)
        self.assertIn("Problem:", text)  # not by colour alone
        self.assertNotIn('role="status"', text)
        for secret in (MODEL_SECRET, GW_SECRET, CLERK_SECRET):
            self.assertNotIn(secret, text)

    async def test_good_state_is_a_status_message(self):
        await self.login()
        row = {"id": "sample", "state": "running", "port": 1, "spend": 1.0, "budget": 25.0, "percent": 4.0, "backup_days": 0, "lockdown": True, "problems": []}
        with mock.patch.object(factory, "health_report", return_value=[row]):
            text = await self.get("/health")
        self.assertRegex(text, r'role="status"[^>]*>All 1 companies are healthy')
        self.assertNotIn('role="alert"', text)
        self.assertNotIn("problem", text.split("<main")[1].replace("Problems", ""))
        self.assertIn("$1.00 / $25 (4%)", text)

    async def test_unreachable_docker_is_explained(self):
        await self.login()
        with mock.patch.object(factory, "health_report", side_effect=factory.Refused("docker is not reachable\nstart it")):
            text = await self.get("/health", 503)
        self.assertIn('role="alert"', text)
        self.assertIn("docker is not reachable", text)

    async def test_nav_links_to_the_new_pages(self):
        await self.login()
        text = await self.get("/")
        for href in ("/backups", "/health", "/audit"):
            self.assertIn(f'<a href="{href}">', text)


class Audit(Base):
    async def test_admin_actions_and_saves_are_logged_without_secrets(self):
        await self.login()
        await self.post("/c/sample/do/stop", {}, "/c/sample")
        await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": "40"}, "/c/sample")
        await self.post("/c/sample/ai", {"ai_model": "bad", "ai_budget": "40"}, "/c/sample", status=422)
        await self.post("/c/sample/settings", {"group": "custom"}, "/c/sample")
        await self.post("/gateway/status", {}, "/gateway")
        await self.post("/c/sample/do/remove", {"confirm": "no"}, "/c/sample", status=422)
        await self.post("/new", NEW)
        lines = audit_lines()
        self.assertEqual([(x["who"], x["command"], x["client"], x["outcome"]) for x in lines],
                         [("admin", "stop", "sample", "ok"), ("admin", "ai-settings", "sample", "ok"), ("admin", "ai-settings", "sample", "refused"),
                          ("admin", "settings", "sample", "ok"), ("admin", "gateway-status", None, lines[4]["outcome"]),
                          ("admin", "remove-client", "sample", "refused"), ("admin", "new-client", "acme", "ok")])
        raw = (TEMP / "data" / "audit.jsonl").read_text()
        for secret in (MODEL_SECRET, GW_SECRET, CLERK_SECRET, TOKEN):
            self.assertNotIn(secret, raw)

    async def test_a_refused_job_is_logged_refused_and_a_busy_one_too(self):
        await self.login()
        await self.post("/c/sample/people/remove", {"value": "owner@example.com"}, "/c/sample")  # the last entry
        token = await self.csrf("/c/sample")
        self.assertTrue(admin.ACTION_LOCK.acquire(blocking=False))
        try:
            await self.client.post("/c/sample/do/stop", data={"csrf": token}, headers=HEAD)
        finally:
            admin.ACTION_LOCK.release()
        self.assertEqual([(x["command"], x["outcome"]) for x in audit_lines()], [("allow-remove", "refused"), ("stop", "refused")])

    async def test_page_newest_first_filter_and_tail(self):
        client_yml("other")
        for i in range(60):
            factory.audit_event(TEMP, "admin", "stop", "sample" if i % 2 else "other", "ok", f"n{i:02d}")
        await self.login()
        text = await self.get("/audit")
        notes = re.findall(r"\bn(\d\d)\b", text)
        self.assertEqual((len(notes), notes[0], notes[-1]), (50, "59", "10"))
        text = await self.get("/audit?tail=200")
        self.assertEqual(len(re.findall(r"\bn\d\d\b", text)), 60)
        text = await self.get("/audit?company=sample&tail=50")
        notes = re.findall(r"\bn(\d\d)\b", text)
        self.assertEqual((len(notes), notes[0]), (30, "59"))
        self.assertRegex(text, r'<label[^>]*for="company"')
        self.assertRegex(text, r'<label[^>]*for="tail"')
        for bad in ("/audit?tail=7", "/audit?company=Bad%20Id"):
            text = await self.get(bad, 422)
            self.assertIn('role="alert"', text)

    async def test_empty_log(self):
        await self.login()
        self.assertIn("No entries", await self.get("/audit"))


class Domains(Base):
    async def test_add_and_remove_a_domain(self):
        await self.login()
        text = await self.post("/c/sample/people/domain", {"domain": " Example.ORG "}, "/c/sample")
        self.assertIn("Finished", text)
        self.assertEqual(self.cfg()["auth"]["allowed_domains"], ["example.org"])
        page = await self.get("/c/sample")
        self.assertRegex(page, r'<th scope="row">example\.org</th><td>Domain</td>')
        self.assertRegex(page, r'<label[^>]*for="domain"')
        await self.post("/c/sample/people/remove", {"value": "example.org"}, "/c/sample")
        self.assertNotIn("allowed_domains", self.cfg()["auth"])
        self.assertEqual([(x["command"], x["outcome"], x["summary"]) for x in audit_lines()],
                         [("allow-add-domain", "ok", "example.org"), ("allow-remove", "ok", "example.org")])

    async def test_bad_domains_are_refused_and_change_nothing(self):
        await self.login()
        before = self.path.read_bytes()
        for bad in ("", "nodot", "a@b.com", "*.example.com", "example.com/x", "has space.com", "x" * 120 + ".com"):
            text = await self.post("/c/sample/people/domain", {"domain": bad}, "/c/sample", status=422)
            self.assertIn('role="alert"', text, bad)
            self.assertIn("is not a domain", text, bad)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.changes(), [])
        self.assertEqual({x["outcome"] for x in audit_lines()}, {"refused"})


class JobPage(Base):
    async def test_working_job_has_check_again_and_no_refresh(self):
        await self.login()
        gate = admin.threading.Event()
        job = admin.start_job("Slow thing", lambda: gate.wait(5) and print("all done"), "/", "x")
        try:
            text = await self.get(f"/job/{job.id}")
            self.assertIn("Working...", text)
            self.assertIn("press Check again", text)  # for browsers without JavaScript
            self.assertIn(f'data-poll="/job/{job.id}/state"', text)
            self.assertIn(f'href="/job/{job.id}">Check again', text)
            self.assertNotIn("refresh", text.lower())
            self.assertNotRegex(text, r"<h1[^>]*autofocus")
        finally:
            gate.set()
            await asyncio.to_thread(job.done.wait, 5)
        text = await self.get(f"/job/{job.id}")
        self.assertRegex(text, r'<h1 tabindex="-1" autofocus>Slow thing</h1>')
        self.assertIn("all done", text)
        self.assertNotIn("Check again", text)

    async def test_no_page_has_a_meta_refresh(self):
        await self.login()
        for path in ("/", "/new", "/backups", "/health", "/audit", "/gateway", "/addresses", "/c/sample"):
            self.assertNotRegex((await self.get(path, 200 if path != "/health" else 200)).lower(), r"http-equiv", path)
        text = await self.post("/c/sample/do/stop", {}, "/c/sample")
        self.assertNotIn("http-equiv", text.lower())


def shop(**changes):
    """A real company: Clerk sign-in on a public-looking name."""
    return chat_yml("shop", hostname="shop.agency.com", name="Shop Ltd",
                    auth={"provider": "clerk", "allowed_emails": ["o@example.com"], "clerk": {"publishable_key": "pk_test_o", "secret_key_ref": "CLERK_SECRET_SAMPLE"}},
                    **changes)


class Addresses(Base):
    async def test_not_allowed_yet_shows_three_steps_and_the_command(self):
        self.tunnel.update(cert=False, created=False, running=False)
        await self.login()
        text = await self.get("/addresses")
        self.assertRegex(text, r'<ol class="steps">(?:(?!</ol>).)*<li>(?:(?!</ol>).)*<li>(?:(?!</ol>).)*<li>')
        self.assertEqual(len(re.findall(r"<li>", re.search(r'<ol class="steps">.*?</ol>', text, re.S).group(0))), 3)
        self.assertIn(f"<pre>{LOGIN}</pre>", text)
        self.assertNotIn("Connect all web addresses", text)
        self.assertNotIn("/addresses/up", text)
        self.assertEqual(re.findall(r'<a href="([^"]+)" aria-current="page">', text), ["/addresses"])
        self.assertEqual(self.changes(), [])

    async def test_allowed_page_has_the_button_and_a_pill_with_text_for_each_company(self):
        shop()
        self.tunnel["hosts"] = ["shop.agency.com"]
        await self.login()
        text = await self.get("/addresses")
        self.assertIn('action="/addresses/up"', text)
        self.assertIn("Connect all web addresses", text)
        self.assertIn("never changed", text)  # existing DNS records
        self.assertNotIn("<pre>", text)
        self.assertRegex(text, r'<th scope="row">Shop Ltd</th>.*?shop\.agency\.com.*?<span class="pill good">Connected</span>')
        self.assertRegex(text, r'sample\.example.*?<span class="pill mut">Test login, stays private</span>')
        self.tunnel["hosts"] = []
        text = await self.get("/addresses")
        self.assertRegex(text, r'Shop Ltd.*?<span class="pill note">Not connected</span>')

    async def test_a_dev_company_is_never_shown_as_connectable(self):
        self.tunnel["hosts"] = ["sample.example"]  # even if it were in the saved config
        await self.login()
        text = await self.get("/addresses")
        self.assertIn("Test login, stays private", text)
        self.assertNotIn(">Connected<", text)

    async def test_test_names_and_ports_stay_private_too(self):
        for cid, host in (("a1", "a1.localhost"), ("a2", "a2.ts.net"), ("a3", "a3.test"), ("a4", "a4.agency.com:8443")):
            chat_yml(cid, hostname=host, auth={"provider": "clerk", "allowed_emails": ["o@example.com"], "clerk": {"publishable_key": "pk_test_o", "secret_key_ref": "CLERK_SECRET_SAMPLE"}})
        await self.login()
        text = await self.get("/addresses")
        self.assertEqual(text.count("stays private"), 5)  # sample + four
        self.assertNotIn("Not connected", text)

    async def test_docker_refusal_is_a_short_message_not_a_broken_page(self):
        self.t_state.side_effect = factory.Refused("docker is not reachable\n  start Docker Desktop")
        await self.login()
        text = await self.get("/addresses")
        self.assertIn('role="alert"', text)
        self.assertIn("docker is not reachable", text)
        self.assertNotIn("start Docker Desktop", text)
        self.assertNotIn("Traceback", text)
        self.assertIn("sample", await self.get("/c/sample"))  # the company page still opens

    async def test_companies_page_never_asks_the_tunnel(self):
        await self.login()
        await self.get("/")
        self.t_state.assert_not_called()
        await self.get("/addresses")
        self.assertEqual(self.t_state.call_count, 1)
        await self.get("/c/sample")
        self.assertEqual(self.t_state.call_count, 2)

    async def test_post_needs_sign_in_csrf_and_origin(self):
        r = await self.client.post("/addresses/up", data={"csrf": "x"}, headers=HEAD)
        self.assertEqual(r.status, 403)  # not signed in
        await self.login()
        token = await self.csrf("/addresses")
        for label, data, headers in (("no csrf", {}, HEAD), ("wrong csrf", {"csrf": "nope"}, HEAD), ("foreign origin", {"csrf": token}, {"Origin": "http://evil.example"}),
                                     ("no origin", {"csrf": token}, {})):
            self.assertEqual((await self.client.post("/addresses/up", data=data, headers=headers)).status, 403, label)
        self.t_up.assert_not_called()
        self.assertEqual(audit_lines(), [])
        self.assertNotEqual((await self.client.get("/addresses/up")).status, 200)

    async def test_the_button_runs_tunnel_up_as_a_job_and_audits_it(self):
        shop()
        await self.login()
        text = await self.post("/addresses/up", {}, "/addresses")
        self.t_up.assert_called_once_with(TEMP)
        self.assertIn("Finished", text)
        self.assertIn("shop.agency.com: connected", text)
        self.assertIn('href="/addresses"', text)
        self.assertEqual([(x["who"], x["command"], x["client"], x["outcome"]) for x in audit_lines()], [("admin", "tunnel-up", None, "ok")])

    async def test_a_job_that_connected_only_some_names_is_shown_as_needing_attention(self):
        self.t_up.side_effect = lambda root: print("shop.agency.com: not connected: cloudflared said no") or 1
        await self.login()
        text = await self.post("/addresses/up", {}, "/addresses")
        self.assertIn("something needs your attention", text)
        self.assertIn("cloudflared said no", text)
        self.assertEqual([x["outcome"] for x in audit_lines()], ["failed"])

    async def test_a_refused_job_is_shown_and_audited(self):
        self.t_up.side_effect = factory.Refused("the Cloudflare login is missing\n  run the login command first")
        await self.login()
        text = await self.post("/addresses/up", {}, "/addresses")
        self.assertIn('role="alert"', text)
        self.assertIn("the Cloudflare login is missing", text)
        self.assertIn("run the login command first", text)
        self.assertEqual([(x["command"], x["outcome"]) for x in audit_lines()], [("tunnel-up", "refused")])

    async def test_busy_is_a_friendly_page(self):
        await self.login()
        token = await self.csrf("/addresses")
        self.assertTrue(admin.ACTION_LOCK.acquire(blocking=False))
        try:
            r = await self.client.post("/addresses/up", data={"csrf": token}, headers=HEAD)
        finally:
            admin.ACTION_LOCK.release()
        self.assertEqual(r.status, 409)
        self.t_up.assert_not_called()
        self.assertEqual([(x["command"], x["outcome"]) for x in audit_lines()], [("tunnel-up", "refused")])

    async def test_company_page_links_to_addresses_only_when_it_is_not_connected(self):
        shop()
        await self.login()
        text = await self.get("/c/shop")
        self.assertIn('href="/addresses"', text)
        self.assertIn("Not connected", text)
        self.tunnel["hosts"] = ["shop.agency.com"]
        text = await self.get("/c/shop")
        self.assertIn("Connected", text)
        self.assertNotIn("Not connected", text)
        self.assertNotIn('href="/addresses"', text.replace('<a href="/addresses">Web addresses</a>', ""))
        text = await self.get("/c/sample")  # test login
        self.assertIn("stays private", text)

    async def test_company_page_survives_a_docker_refusal(self):
        shop()
        self.t_state.side_effect = factory.Refused("docker is not reachable")
        await self.login()
        text = await self.get("/c/shop")
        self.assertIn("docker is not reachable", text)
        self.assertIn("Shop Ltd", text)

    async def test_next_steps_after_creating_a_company_link_to_addresses(self):
        await self.login()
        data = {**CHAT, "id": "acme", "hostname": "acme.agency.com", "auth": "clerk", "clerk_publishable_key": "pk_test_x", "clerk_secret_ref": "CLERK_SECRET_SAMPLE"}
        text = await self.post("/new", data)
        self.assertRegex(text, r'<ol class="steps">.*href="/addresses".*Check that it opens')
        text = await self.post("/new", {**NEW, "id": "devco", "hostname": "devco.agency.com"})  # dev login: never public, so no link
        self.assertNotRegex(text.split("<h2>What happened")[0], r'<ol class="steps">.*href="/addresses"')
        self.t_state.assert_not_called()

    async def test_no_secret_on_the_page(self):
        (TEMP / "data" / "cloudflare").mkdir(parents=True)
        (TEMP / "data" / "cloudflare" / "cert.pem").write_text("-----BEGIN ARGO TUNNEL TOKEN-----\nPEMSECRET123\n")
        (TEMP / "data" / "cloudflare" / "tunnel.json").write_text('{"TunnelSecret":"TUNSECRET456","TunnelID":"abc"}')
        shop()
        await self.login()
        for state in ({"cert": True, "created": True, "running": True, "hosts": ["shop.agency.com"]}, {"cert": False, "created": False, "running": False, "hosts": []}):
            self.tunnel.update(state)
            for path in ("/addresses", "/c/shop", "/"):
                text = await self.get(path)
                for secret in ("PEMSECRET123", "TUNSECRET456", GW_SECRET, MODEL_SECRET, CLERK_SECRET):
                    self.assertNotIn(secret, text, path)
        self.assertNotRegex(await self.get("/addresses"), r"<(script|link|img)\b")


class Busy(Base):
    async def test_busy_refusal_from_the_factory_is_a_friendly_alert(self):
        await self.login()
        busy = factory.Refused("sample is busy: another command (stop, pid 12) is changing it")
        with mock.patch.object(factory, "stop", side_effect=busy):
            text = await self.post("/c/sample/do/stop", {}, "/c/sample")
        self.assertRegex(text, r'role="alert"')
        self.assertIn("Another change to this company is running", text)
        self.assertNotIn("pid 12", text)
        before = self.path.read_bytes()
        with mock.patch.object(factory, "save_client", side_effect=busy):
            text = await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": "40"}, "/c/sample", status=422)
        self.assertIn("Another change to this company is running", text)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([x["outcome"] for x in audit_lines()], ["refused", "refused"])


def chat_yml(cid="sample", **changes):
    """A LibreChat company (no egress, skills or features)."""
    return client_yml(cid, hermes_version=None, librechat_version="0.8.9", egress_allow=[], skills=[], features=None, **changes)


CHAT = {**NEW, "app": "librechat"}


class NewForm(Base):
    async def test_defaults_for_both_apps(self):
        preset_file("general-assistant", "tone: Plain, friendly and brief.\nconnector: gateway\nmodel: anthropic/fusion\nmonthly_budget: 50\n")
        await self.login()
        text = await self.get("/new")
        self.assertRegex(text, r'<input type="radio" id="app_librechat" name="app" value="librechat" checked>')
        self.assertNotRegex(text, r'value="hermes" checked')
        self.assertIn("Chat assistant (LibreChat)", text)
        self.assertRegex(text, r'Recommended</span>')
        self.assertIn("Fast, like ChatGPT. Every person has a private account.", text)
        self.assertIn("Working agent (Hermes)", text)
        self.assertIn("The whole company shares one account. Slower, and uses far more AI budget.", text)
        self.assertRegex(text, r'<fieldset class="choices"><legend>')
        self.assertRegex(text, r'<details><summary>Advanced settings</summary>')  # closed
        self.assertIn('<option value="general-assistant" selected>', text)
        self.assertIn('<option value="gateway" selected>', text)
        self.assertNotRegex(text, r'<label[^>]*for="id"[^>]*>[^<]*</label>\s*(<p[^>]*>.*?</p>)?\s*<input[^>]*required')  # the id is optional
        # without any id, model or budget typed: the preset provides them, for each app
        for app, name in (("librechat", "Chat Co"), ("hermes", "Agent Co")):
            data = {"app": app, "name": name, "hostname": f"{app}.example", "auth": "dev", "people": "a@x.example", "preset": "general-assistant", "connector": "gateway"}
            self.assertIn("Finished", await self.post("/new", data))
            cfg = factory.load(TEMP, "chat-co" if app == "librechat" else "agent-co")
            self.assertEqual(factory.app_of(cfg), app)
            self.assertEqual((cfg["ai"]["model"], cfg["ai"]["monthly_budget"]), ("anthropic/fusion", 50))
            self.assertEqual(factory.locked_down(cfg), True)

    async def test_an_invalid_default_preset_is_not_preselected_and_an_error_opens_advanced(self):
        preset_file("general-assistant", "tone: 5\n")
        await self.login()
        self.assertNotIn('value="general-assistant" selected', await self.get("/new"))
        text = await self.post("/new", {**CHAT, "monthly_budget": "lots"}, status=422)
        self.assertRegex(text, r"<details open><summary>Advanced settings")
        text = await self.post("/new", {**CHAT, "name": ""}, status=422)  # an error in a plain field: advanced stays closed
        self.assertRegex(text, r"<details><summary>Advanced settings")
        self.assertIn("Enter the company name", text)

    async def test_the_kept_values_include_the_app_choice(self):
        await self.login()
        text = await self.post("/new", {**NEW, "app": "hermes", "people": ""}, status=422)
        self.assertRegex(text, r'id="app_hermes" name="app" value="hermes" checked')
        text = await self.post("/new", {**NEW, "app": "robot"}, status=422)
        self.assertIn("Choose the kind of assistant", text)

    async def test_id_is_made_from_the_name(self):
        await self.login()
        data = {**CHAT, "id": "", "name": "Café Müller & Sons!"}
        self.assertIn("Finished", await self.post("/new", data))
        self.assertTrue((TEMP / "clients/cafe-muller-sons/client.yml").is_file())
        self.assertIn("Finished", await self.post("/new", data))  # the name again: the id is taken, so -2
        self.assertTrue((TEMP / "clients/cafe-muller-sons-2/client.yml").is_file())
        self.assertIn("Finished", await self.post("/new", data))
        self.assertTrue((TEMP / "clients/cafe-muller-sons-3/client.yml").is_file())
        text = await self.post("/new", {**data, "name": "The " + "very long company name " * 3}, status=200)
        made = [p.name for p in (TEMP / "clients").iterdir() if p.name.startswith("the-very")]
        self.assertEqual(len(made), 1)
        self.assertRegex(made[0], factory.CLIENT_ID)
        self.assertLessEqual(len(made[0]), 31)
        long = made[0]
        await self.post("/new", {**data, "name": "The " + "very long company name " * 3})  # the cut id is kept short with its suffix
        made = [p.name for p in (TEMP / "clients").iterdir() if p.name.startswith("the-very")]
        self.assertEqual(sorted(made), sorted([long, long[:29].rstrip("-") + "-2"]))
        for name in made:
            self.assertRegex(name, factory.CLIENT_ID)

    async def test_a_name_that_gives_no_id_asks_for_one(self):
        await self.login()
        for name in ("!!!", "  ---  ", "日本語"):
            text = await self.post("/new", {**CHAT, "id": "", "name": name}, status=422)
            self.assertIn("No short id could be made", text, name)
            self.assertRegex(text, r"<details open><summary>Advanced settings")
            self.assertIn(f'value="{name.strip()}"', text)
        self.assertIn("Finished", await self.post("/new", {**CHAT, "id": "my-id", "name": "!!!"}))  # a typed id works for any name

    async def test_an_unfinished_company_with_a_made_id_is_resumed_not_duplicated(self):
        await self.login()
        data = {**CHAT, "id": ""}
        self.fake.fail["start"] = (1, b"boom")
        await self.post("/new", data)
        self.assertTrue((TEMP / "clients/acme-ltd/client.yml").is_file())
        self.fake.fail = {}
        text = await self.post("/new", data)
        self.assertIn("resuming", text)
        self.assertEqual(sorted(p.name for p in (TEMP / "clients").iterdir()), ["acme-ltd", "sample"])

    async def test_clerk_names_are_prefilled_from_env_but_never_the_secret(self):
        sk = "sk_test_NeverShownAnywhere77"
        (TEMP / ".env").write_text(f"NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_test_abc123\nCLERK_SECRET_KEY={sk}\n")
        await self.login()
        text = await self.get("/new")
        self.assertIn('value="pk_test_abc123"', text)
        self.assertIn('value="CLERK_SECRET_KEY"', text)
        self.assertNotIn(sk, text)
        (TEMP / ".env").write_text(f"NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_live_zzz\nCLERK_SECRET_KEY={sk}\n")  # not a test key: not shown
        text = await self.get("/new")
        self.assertNotIn("pk_live_zzz", text)
        self.assertNotIn('value="CLERK_SECRET_KEY"', text)
        (TEMP / ".env").write_text(f"NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_test_abc123\nCLERK_SECRET_KEY={sk}\n")
        client_yml("other", auth={"provider": "clerk", "allowed_emails": ["o@example.com"], "clerk": {"publishable_key": "pk_test_o", "secret_key_ref": "CLERK_SECRET_KEY"}})
        text = await self.get("/new")  # another company already uses that name: factory.check_refs would refuse it
        self.assertNotIn('value="CLERK_SECRET_KEY"', text)
        self.assertNotIn(sk, text)

    async def test_contact_comes_from_the_newest_company_that_has_one(self):
        client_yml("old", settings__contact="old@agency.example")
        client_yml("newer", settings__contact="newer@agency.example")
        client_yml("nocontact")
        for name, t in (("old", 1_000), ("newer", 2_000), ("nocontact", 3_000), ("sample", 500)):
            os.utime(TEMP / "clients" / name / "client.yml", (t, t))
        await self.login()
        text = await self.get("/new")
        self.assertIn('value="newer@agency.example"', text)
        self.assertNotIn("old@agency.example", text)

    async def test_the_other_sign_in_kinds_boxes_are_ignored(self):
        await self.login()
        (TEMP / ".env").write_text("CLERK_SECRET_SAMPLE=sk_test_x\n")
        data = {**CHAT, "auth": "dev", "clerk_publishable_key": "pk_test_x", "clerk_secret_ref": "CLERK_SECRET_SAMPLE", "cf_aud": "a"}
        self.assertIn("Finished", await self.post("/new", data))
        self.assertEqual(factory.load(TEMP, "acme")["auth"], {"provider": "dev", "allowed_emails": ["ann@acme.example", "bob@acme.example"]})

    async def test_draft_config_is_what_factory_writes_for_both_apps(self):
        preset_file("full", "tone: Calm.\nstarters: [Hello there, Second one]\nfeatures: {web: false}\ncustom: {company: {region: UK}}\nlockdown: false\n"
                            "model: anthropic/m\nmonthly_budget: 9\n")
        (TEMP / ".env").write_text("CLERK_SECRET_SAMPLE=sk_test_x\n")
        for app in ("librechat", "hermes"):
            for preset in ("", "full"):
                for contact in ("", "help@a.example"):
                    cid = f"{app[:3]}-{preset or 'none'}-{'c' if contact else 'n'}"
                    v = {**NEW, "app": app, "id": cid, "preset": preset, "contact": contact, "auth": "clerk", "clerk_publishable_key": "pk_test_x",
                         "clerk_secret_ref": "CLERK_SECRET_SAMPLE", "budget": 20.0, "model": "anthropic/x" if not preset else "", "monthly_budget": "20" if not preset else "",
                         "key_ref": "", "base_url": "", "cf_team_domain": "", "cf_aud": ""}
                    v["budget"] = float(v["monthly_budget"]) if v["monthly_budget"] else None
                    loaded = factory.load_preset(TEMP, preset) if preset else {}
                    a = admin.namespace(v, ["a@x.example"], cid)
                    drafted = yaml.safe_dump(admin.draft_config(a, loaded), sort_keys=False)
                    for other in TEMP.glob("clients/*/client.yml"):  # the secret name may be used by one company only
                        if other.parent.name != "sample":
                            other.unlink()
                    with contextlib.redirect_stdout(io.StringIO()):
                        factory.new_client(TEMP, a)
                    self.assertEqual((TEMP / "clients" / cid / "client.yml").read_text(encoding="utf-8"), drafted, cid)
                    shutil.rmtree(TEMP / "clients" / cid)


class Dashboard(Base):
    async def test_summary_cards_and_buttons(self):
        chat_yml("chatco", name="Chat Co")
        await self.login()
        text = await self.get("/")
        self.assertIn("2 companies, 0 running, 0 need attention.", text)
        self.assertIn('<ul class="grid">', text)
        self.assertEqual(text.count('class="co"'), 2)
        self.assertRegex(text, r'<span class="pill mut">Chat</span><span class="pill mut">Stopped</span>')  # state is a word, not only a colour
        self.assertRegex(text, r'<span class="pill mut">Agent</span>')
        self.assertIn("1 person", text)
        self.assertRegex(text, r'href="https://sample\.example" target="_blank" rel="noopener"')
        self.assertIn('href="/c/sample"', text)
        self.assertIn('action="/c/sample/do/start"', text)  # stopped: Start straight from the card
        self.assertRegex(text, r"of \$25|budget \$25")
        self.assertRegex(text, r'<a href="/" aria-current="page">Companies</a>')
        await self.post("/c/sample/do/start", {}, "/")
        text = await self.get("/")
        self.assertIn("2 companies, 1 running", text)
        self.assertNotIn('action="/c/sample/do/start"', text)  # running: no Start
        self.assertIn('action="/c/chatco/do/start"', text)

    async def test_spend_is_shown_as_text_with_a_bar(self):
        self.gw.vks = None
        await self.login()
        with mock.patch.object(factory, "list_vks", return_value=[{"name": factory.vk_name("sample"), "budgets": [{"current_usage": 3.2, "max_limit": 50}]}]):
            text = await self.get("/")
        self.assertIn("$3.20 of $50", text)
        self.assertRegex(text, r'<meter min="0" max="50" value="3.2"')

    async def test_empty_state(self):
        shutil.rmtree(TEMP / "clients")
        await self.login()
        text = await self.get("/")
        self.assertIn("No companies yet", text)
        self.assertIn('href="/new">Add the first company', text)
        self.assertNotIn("class=\"grid\"", text)

    async def test_problem_states_need_attention(self):
        await self.login()
        self.fake.have.add("fac-sample-gate")  # the gate is up but the agent is not: unhealthy
        text = await self.get("/")
        self.assertIn("0 running, 1 needs attention", text)
        self.assertRegex(text, r'<span class="pill err">Problem</span>')


class CompanyPage(Base):
    async def test_chat_company_has_no_features_or_lockdown_and_forged_posts_change_nothing(self):
        chat_yml(settings__working_hours="09:00-17:00 Europe/London")
        await self.login()
        text = await self.get("/c/sample")
        for gone in ('id="lockdown"', "feat_", "What the assistant may do", 'name="group" value="access"', "Lock-down"):
            self.assertNotIn(gone, text, gone)
        self.assertIn('id="ai_starters"', text)
        self.assertIn('id="ai_tone"', text)
        self.assertIn('id="ai_contact"', text)
        self.assertRegex(text, r"<span class=\"pill mut\">Chat</span>")
        before = self.path.read_bytes()
        forged = {"group": "access", "lockdown": "off", "feat_terminal": "on", "feat_web": "off"}
        text = await self.post("/c/sample/settings", forged, "/c/sample", status=422)
        self.assertIn("no features or lock-down", text)
        self.assertEqual(self.path.read_bytes(), before)
        await self.post("/c/sample/settings", {**forged, "group": "custom", "custom_company": "region = UK"}, "/c/sample")  # only the custom group is read
        cfg = self.cfg()
        self.assertNotIn("features", cfg)
        self.assertEqual((cfg["settings"], cfg["custom"]), (yaml.safe_load(before)["settings"], {"company": {"region": "UK"}}))  # no lock-down key added
        await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": "40", "feat_web": "off", "lockdown": "off"}, "/c/sample")
        cfg = self.cfg()
        self.assertEqual((cfg["settings"]["working_hours"], "lockdown" in cfg["settings"], "features" in cfg), ("09:00-17:00 Europe/London", False, False))

    async def test_hermes_company_shows_features_and_lockdown_with_words(self):
        await self.login()
        text = await self.get("/c/sample")
        self.assertIn('id="lockdown"', text)
        self.assertIn("feat_terminal", text)
        self.assertIn("What the assistant may do", text)
        self.assertNotIn("ai_starters", text)
        self.assertRegex(text, r"<span class=\"pill mut\">Agent</span>")
        order = [text.index(x) for x in ('id="people"', 'id="assistant"', 'id="access"', 'id="custom"', 'id="maintenance"', 'class="danger"')]
        self.assertEqual(order, sorted(order))

    async def test_starters_tone_and_contact_are_saved_through_the_same_path(self):
        chat_yml()
        await self.login()
        data = {"ai_model": "openai/gpt-x", "ai_budget": "40", "ai_tone": "Calm and brief.", "ai_contact": "help@agency.example",
                "ai_starters": "Draft a reply\n\n  Summarise this  \nPlan my day"}
        text = await self.post("/c/sample/ai", data, "/c/sample")
        self.assertIn("Saved", text)
        self.assertRegex(text, r'action="/c/sample/do/restart"[^>]*>.*?name="csrf".*?Restart now to apply')  # the button next to the notice
        cfg = self.cfg()
        self.assertEqual((cfg["settings"]["tone"], cfg["settings"]["contact"], cfg["settings"]["starters"]),
                         ("Calm and brief.", "help@agency.example", ["Draft a reply", "Summarise this", "Plan my day"]))
        page = await self.get("/c/sample")
        self.assertIn("Draft a reply\nSummarise this\nPlan my day", page)
        await self.post("/c/sample/ai", {**data, "ai_contact": "", "ai_starters": ""}, "/c/sample")  # empty: back to the standard ones
        self.assertEqual(("contact" in self.cfg()["settings"], "starters" in self.cfg()["settings"]), (False, False))

    async def test_too_long_or_wrong_values_are_refused_and_kept_in_the_form(self):
        chat_yml()
        await self.login()
        base = {"ai_model": "openai/gpt-x", "ai_budget": "40", "ai_tone": "Fine.", "ai_contact": "", "ai_starters": "One"}
        before = self.path.read_bytes()
        for label, change, why in (("tone", {"ai_tone": "t" * 501}, "1 to 500 characters"), ("empty tone", {"ai_tone": ""}, "1 to 500 characters"),
                                   ("contact", {"ai_contact": "c" * 121}, "120 characters"), ("5 starters", {"ai_starters": "a\nb\nc\nd\ne"}, "at most 4"),
                                   ("long starter", {"ai_starters": "x" * 121}, "120 characters or fewer"), ("same starter", {"ai_starters": "a\na"}, "must be different"),
                                   ("tab", {"ai_starters": "a\tb"}, "control characters")):
            text = await self.post("/c/sample/ai", {**base, **change}, "/c/sample", status=422)
            self.assertIn('role="alert"', text, label)
            self.assertIn(why, text, label)
            self.assertEqual(self.path.read_bytes(), before, label)
        text = await self.post("/c/sample/ai", {**base, "ai_tone": "t" * 501}, "/c/sample", status=422)
        self.assertIn("t" * 501, text)  # what was typed stays
        # the old two-field form (no tone, contact or starters) leaves them alone
        await self.post("/c/sample/ai", {"ai_model": "openai/gpt-y", "ai_budget": "41"}, "/c/sample")
        self.assertEqual(self.cfg()["settings"]["tone"], factory.load(TEMP, "sample")["settings"]["tone"])

    async def test_hermes_ignores_a_forged_starters_field_and_edits_tone(self):
        await self.login()
        await self.post("/c/sample/ai", {"ai_model": "openai/gpt-x", "ai_budget": "40", "ai_tone": "Formal.", "ai_starters": "Hi"}, "/c/sample")
        self.assertEqual((self.cfg()["settings"]["tone"], "starters" in self.cfg()["settings"]), ("Formal.", False))

    async def test_start_button_only_when_stopped(self):
        await self.login()
        text = await self.get("/c/sample")
        self.assertIn('action="/c/sample/do/start"', text)
        self.assertNotIn('action="/c/sample/do/restart"', text)
        await self.post("/c/sample/do/start", {}, "/c/sample")
        text = await self.get("/c/sample")
        self.assertNotIn('action="/c/sample/do/start"', text)
        self.assertIn('action="/c/sample/do/restart"', text)
        self.assertRegex(text, r'target="_blank" rel="noopener"')

    async def test_headings_are_in_order_and_the_page_has_one_h1(self):
        await self.login()
        for path in ("/", "/c/sample", "/new"):
            text = await self.get(path)
            levels = [int(x) for x in re.findall(r"<h([1-6])", text)]
            self.assertEqual(levels.count(1), 1, path)
            for before, after in zip(levels, levels[1:]):
                self.assertLessEqual(after, before + 1, path)


class JobHelpers(Base):
    async def test_job_state_needs_sign_in_and_returns_json(self):
        gate = threading.Event()
        job = admin.start_job("Slow thing", lambda: gate.wait(5) and print("ok"), "/", "x")
        try:
            self.assertEqual((await self.client.get(f"/job/{job.id}/state")).status, 403)
            await self.login()
            r = await self.client.get(f"/job/{job.id}/state")
            self.assertEqual((r.status, r.content_type, await r.json()), (200, "application/json", {"state": "working"}))
        finally:
            gate.set()
            await asyncio.to_thread(job.done.wait, 5)
        self.assertEqual(await (await self.client.get(f"/job/{job.id}/state")).json(), {"state": "done"})
        self.assertEqual((await self.client.get("/job/nope/state")).status, 404)

    async def test_app_js_needs_sign_in_and_the_csp_is_unchanged(self):
        self.assertEqual((await self.client.get("/app.js")).status, 403)
        await self.login()
        r = await self.client.get("/app.js")
        self.assertEqual((r.status, r.content_type), (200, "text/javascript"))
        self.assertIn("/job/", (await r.text()) + "/job/") and self.assertNotIn("eval(", await r.text())
        expected = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for path in ("/app.js", "/", "/new"):
            self.assertEqual((await self.client.get(path)).headers["Content-Security-Policy"], expected, path)
        self.assertEqual(admin.CSP, expected)

    async def test_only_job_pages_load_the_script_and_no_inline_script_exists(self):
        await self.login()
        text = await self.post("/c/sample/do/start", {}, "/c/sample")
        self.assertNotIn("<script", text)  # a finished job needs none
        gate = threading.Event()
        job = admin.start_job("Slow thing", lambda: gate.wait(5) and print("ok"), "/", "x")
        try:
            text = await self.get(f"/job/{job.id}")
            self.assertEqual(re.findall(r"<script[^>]*>", text), ['<script src="/app.js" defer>'])
        finally:
            gate.set()
            await asyncio.to_thread(job.done.wait, 5)

    async def test_welcome_note_has_a_copy_button_hidden_without_javascript(self):
        client_yml(auth={"provider": "cloudflare-access", "allowed_emails": ["owner@example.com"], "cloudflare": {"team_domain": "https://t.cloudflareaccess.com", "aud": "a"}})
        await self.login()
        text = await self.post("/c/sample/do/welcome", {}, "/c/sample")
        self.assertRegex(text, r'<button type="button" hidden data-copy="note">Copy the note</button>')
        self.assertIn('<script src="/app.js" defer>', text)
        self.assertRegex(text, r'<textarea[^>]*readonly[^>]*id="note"|<textarea id="note"[^>]*readonly')

    async def test_next_steps_after_a_new_clerk_company(self):
        await self.login()
        data = {**CHAT, "auth": "clerk", "clerk_publishable_key": "pk_test_x", "clerk_secret_ref": "CLERK_SECRET_SAMPLE"}
        text = await self.post("/new", data)
        self.assertIn("Next steps", text)
        self.assertRegex(text, r'<ol class="steps">.*Open assistant.*Welcome note.*href="/c/acme#people"', )
        self.assertIn('action="/c/acme/do/welcome"', text)
        self.assertIn("acme listening on the docker host", text)  # the factory's own text is still there
        for secret in (CLERK_SECRET, MODEL_SECRET, GW_SECRET):
            self.assertNotIn(secret, text)

    async def test_no_secret_value_on_any_page(self):
        sk = "sk_test_NeverShownAnywhere77"
        (TEMP / ".env").write_text(f"NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_test_abc123\nCLERK_SECRET_KEY={sk}\nGATEWAY_ANTHROPIC_KEY={GW_SECRET}\nSAMPLE_API_KEY={MODEL_SECRET}\n")
        os.environ["CLERK_SECRET_KEY"] = sk
        chat_yml("chatco", auth={"provider": "clerk", "allowed_emails": ["o@example.com"], "clerk": {"publishable_key": "pk_test_o", "secret_key_ref": "CLERK_SECRET_SAMPLE"}})
        await self.login()
        text = await self.post("/new", {**CHAT, "auth": "clerk", "clerk_publishable_key": "pk_test_abc123", "clerk_secret_ref": "CLERK_SECRET_KEY"})
        pages = [text, *[await self.get(p) for p in ("/", "/new", "/gateway", "/health", "/backups", "/audit", "/c/sample", "/c/chatco", "/c/acme")]]
        for page in pages:
            for secret in (sk, GW_SECRET, MODEL_SECRET, CLERK_SECRET):
                self.assertNotIn(secret, page)
        self.assertIn("CLERK_SECRET_KEY", pages[2])  # the NAME is fine
        self.assertNotIn(sk, (TEMP / "data" / "audit.jsonl").read_text())

    async def test_the_current_page_is_marked_in_the_top_bar(self):
        await self.login()
        for path in ("/new", "/backups", "/health", "/audit", "/gateway", "/addresses"):
            text = await self.get(path)
            self.assertEqual(re.findall(r'<a href="([^"]+)" aria-current="page">', text), [path], path)
        self.assertRegex(await self.get("/c/sample"), r'<a href="/" aria-current="true">Companies</a>')


if __name__ == "__main__":
    unittest.main(verbosity=2)
