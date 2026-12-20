# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = []
# ///
import contextlib
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import invites
from invites import parse_people

KEY = "sk_test_SECRETVALUE123"


class Fake(BaseHTTPRequestHandler):
    seen = []
    def log_message(self, *a):
        pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append((self.path, body, self.headers.get("Authorization"), self.headers.get("Content-Type")))
        who = body.get("email_address") or body.get("identifier")
        code, resp = 200, {"id": "inv_1"}
        if who.startswith("dup"):
            code, resp = 422, {"errors": [{"code": "duplicate_record", "message": "already there"}]}
        elif who.startswith("exist"):
            code, resp = 400, {"errors": [{"code": "form_identifier_exists", "message": "exists"}]}
        elif who.startswith("bad"):
            code, resp = 403, {"errors": [{"code": "forbidden", "message": "x" * 300}]}
        elif who.startswith("boom"):
            code, resp = 500, {}
        data = json.dumps(resp).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ParseTests(unittest.TestCase):
    def test_pasted_lines(self):
        self.assertEqual(parse_people("a@x.com\nb@x.com\n"), (["a@x.com", "b@x.com"], []))

    def test_mixed_separators(self):
        e, p = parse_people("a@x.com, b@x.com;c@x.com  d@x.com\te@x.com\n\nf@x.com")
        self.assertEqual(e, [f"{c}@x.com" for c in "abcdef"])
        self.assertEqual(p, [])

    def test_upper_case_and_dupes(self):
        e, p = parse_people("A@X.com\na@x.com\nB@x.com, b@X.COM")
        self.assertEqual((e, p), (["a@x.com", "b@x.com"], []))

    def test_csv_header(self):
        e, p = parse_people("Name,Email,Role\nAnn,Ann@x.com,dev\n\"Bo, B\",bo@x.com,ops\nCy,,x\n")
        self.assertEqual((e, p), (["ann@x.com", "bo@x.com"], []))

    def test_csv_header_semicolon_and_bad_line(self):
        e, p = parse_people("id;EMAIL\n1;a@x.com\n2;nope\n")
        self.assertEqual(e, ["a@x.com"])
        self.assertEqual(p, ["line 3: 'nope' is not an email address"])

    def test_csv_without_header(self):
        e, p = parse_people("ann@x.com,Ann\nbo@x.com,Bo\n")
        self.assertEqual(e, ["ann@x.com", "bo@x.com"])
        self.assertEqual(len(p), 2)  # names are not emails
        self.assertTrue(p[0].startswith("line 1: 'ann'"))

    def test_bad_entries_line_numbers(self):
        e, p = parse_people("a@x.com\n\nb@x.com\nbob@\n@x.com c@x.com a*@x.com\n")
        self.assertEqual(e, ["a@x.com", "b@x.com", "c@x.com"])
        self.assertEqual(p, ["line 4: 'bob@' is not an email address", "line 5: '@x.com' is not an email address",
                             "line 5: 'a*@x.com' is not an email address"])

    def test_long_token_clipped(self):
        _, p = parse_people("z" * 200)
        self.assertEqual(p, ["line 1: '" + "z" * 60 + "' is not an email address"])

    def test_empty(self):
        self.assertEqual(parse_people(""), ([], []))


class InviteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Fake)
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        Fake.seen.clear()

    def test_exact_request(self):
        out = invites.invite(KEY, ["a@x.com"], "https://app.example/sign-in", self.url)
        self.assertEqual(out, [("a@x.com", "invited")])
        self.assertEqual(Fake.seen, [("/v1/invitations", {"email_address": "a@x.com", "redirect_url": "https://app.example/sign-in",
                                                          "notify": True, "ignore_existing": True}, "Bearer " + KEY, "application/json")])

    def test_outcomes_do_not_stop_others(self):
        out = invites.invite(KEY, ["dup@x.com", "exist@x.com", "bad@x.com", "boom@x.com", "ok@x.com"], "https://r", self.url)
        self.assertEqual(out[0], ("dup@x.com", "already invited or member"))
        self.assertEqual(out[1], ("exist@x.com", "already invited or member"))
        self.assertEqual(out[2], ("bad@x.com", "failed: " + "x" * 120))
        self.assertTrue(out[3][1].startswith("failed: "))
        self.assertEqual(out[4], ("ok@x.com", "invited"))
        self.assertEqual(len(Fake.seen), 5)

    def test_allowlist_request(self):
        out = invites.allowlist(KEY, ["a@x.com", "dup@x.com"], self.url)
        self.assertEqual(out, [("a@x.com", "invited"), ("dup@x.com", "already invited or member")])
        self.assertEqual(Fake.seen[0], ("/v1/allowlist_identifiers", {"identifier": "a@x.com", "notify": False},
                                        "Bearer " + KEY, "application/json"))

    def test_live_key_refused(self):
        live = "sk_live_TOPSECRET999"
        for fn in (lambda: invites.invite(live, ["a@x.com"], "https://r", self.url), lambda: invites.allowlist(live, ["a@x.com"], self.url)):
            with self.assertRaises(ValueError) as cm:
                fn()
            self.assertNotIn("TOPSECRET", str(cm.exception))
            self.assertNotIn(live, str(cm.exception))
        self.assertEqual(Fake.seen, [])

    def test_secret_never_leaks(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            res = invites.invite(KEY, ["bad@x.com", "ok@x.com"], "https://r", self.url)
            res += invites.invite(KEY, ["a@x.com"], "https://r", "http://127.0.0.1:1")  # connection refused
        self.assertTrue(res[2][1].startswith("failed: "))
        self.assertNotIn("SECRETVALUE", buf.getvalue() + repr(res))
        with self.assertRaises(ValueError) as cm:
            invites.invite("sk_live_SECRETVALUE", ["a@x.com"], "https://r", self.url)
        self.assertNotIn("SECRETVALUE", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
