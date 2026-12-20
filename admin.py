# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["aiohttp==3.14.5", "pyyaml==6.0.3", "jsonschema==4.25.1"]
# ///
"""Local admin web page for the client factory (PLAN_ADMIN.md part D).

    uv run admin.py        then open the one address it prints (http://127.0.0.1:3100/?t=<token>)

It only listens on 127.0.0.1:3100 on this PC. It calls the same functions as factory.py and reads and writes the same
clients/<id>/client.yml files; there is no database. It never shows a secret: it lists environment variable NAMES only.
"""
import asyncio
import contextlib
import hmac
import html
import io
import math
import os
import re
import secrets
import sys
import tempfile
import threading
import traceback
import unicodedata
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from aiohttp import web

import factory
import invites
import librechat

HOST, PORT = "127.0.0.1", 3100
NETLOC, ORIGIN = f"{HOST}:{PORT}", f"http://{HOST}:{PORT}"
COOKIE = "admin_session"
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
# ponytail: one action at a time. factory.py prints to stdout, which is process-wide, so two actions would mix their output.
ACTION_LOCK = threading.Lock()
JOBS = {}
FEATURE_NAMES = ("terminal", "file", "web", "browser", "code_execution", "image_gen", "memory", "skills", "vision", "delegation", "cronjob")
FEATURE_WORDS = {"terminal": "Run commands", "file": "Read and write files", "web": "Search the web", "browser": "Browse websites",
                 "code_execution": "Run code", "image_gen": "Make images", "memory": "Remember things between chats",
                 "skills": "Use skills", "vision": "Look at pictures", "delegation": "Hand work to helper agents",
                 "cronjob": "Scheduled tasks"}
STATE_WORDS = {"running": "Running", "starting": "Starting", "stopped": "Stopped", "unhealthy": "Problem", "invalid": "Invalid settings",
               "unknown": "Unknown"}
PILLS = {"running": "good", "starting": "note", "stopped": "mut", "unhealthy": "err", "invalid": "err", "unknown": "note"}
MESSAGES = {"saved": "Saved. The change reaches the assistant after a restart (everyone is signed out for a moment)."}
NAV = (("/", "Companies"), ("/new", "New company"), ("/backups", "Backups"), ("/health", "Health"), ("/audit", "Audit log"), ("/gateway", "AI gateway"), ("/addresses", "Web addresses"))
# Served at /app.js (same sign-in as every page; the CSP allows scripts from 'self' only). Progressive enhancement: every page works without it.
APP_JS = """(()=>{
const p=document.querySelector("[data-poll]");
if(p){const was=p.dataset.state;setInterval(()=>fetch(p.dataset.poll,{cache:"no-store"}).then(r=>r.ok?r.json():{}).then(j=>{if(j.state&&j.state!==was)location.reload()}).catch(()=>{}),1000)}
const b=document.querySelector("[data-copy]");
if(b){b.hidden=false;b.onclick=()=>{const t=document.getElementById(b.dataset.copy),done=()=>{document.getElementById("copied").textContent="Copied."};
(navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).then(done,()=>{t.select();document.execCommand("copy");done()})}}
})();
"""
e = html.escape

CSS = """/* Hallmark · v2.0.0 · shape: app screen · theme: shadcn neutral in plain CSS (by request) · redesign: full · modes: light+dark */
:root{color-scheme:light dark;--font:system-ui,-apple-system,"Segoe UI",sans-serif;--mono:ui-monospace,"Cascadia Mono",Consolas,monospace;
--bg:oklch(.982 .003 230);--card:oklch(.997 .001 230);--soft:oklch(.952 .006 230);--fg:oklch(.22 .015 235);--mut:oklch(.47 .015 235);--line:oklch(.895 .008 230);
--edge:oklch(.63 .015 235);--acc:oklch(.44 .085 225);--acc2:oklch(.38 .08 225);--accfg:oklch(.985 .005 225);
--bad:oklch(.46 .17 25);--badbg:oklch(.955 .022 20);--ok:oklch(.42 .095 152);--okbg:oklch(.953 .035 155);--warn:oklch(.44 .09 70);--warnbg:oklch(.957 .04 85);
--r:.625rem;--r2:.4375rem;--ctl:2.25rem;--t:.12s ease-out}
@media (prefers-color-scheme:dark){:root{--bg:oklch(.175 .008 235);--card:oklch(.212 .01 235);--soft:oklch(.268 .012 235);--fg:oklch(.945 .005 230);--mut:oklch(.735 .013 230);
--line:oklch(.31 .012 235);--edge:oklch(.54 .015 235);--acc:oklch(.8 .085 220);--acc2:oklch(.87 .07 220);--accfg:oklch(.2 .03 235);
--bad:oklch(.79 .115 20);--badbg:oklch(.285 .06 20);--ok:oklch(.83 .12 155);--okbg:oklch(.285 .045 155);--warn:oklch(.85 .105 82);--warnbg:oklch(.295 .045 75)}}
*{box-sizing:border-box}
html{scroll-padding-top:5rem;-webkit-text-size-adjust:100%}
html,body{overflow-x:clip}
body{margin:0;font-family:var(--font);font-size:.9375rem;line-height:1.55;background:var(--bg);color:var(--fg)}
[hidden]{display:none!important}
::selection{background:var(--acc);color:var(--accfg)}
header{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line)}
header nav,main{max-width:72rem;margin:0 auto;padding:0 1.5rem}
main{padding-top:2rem;padding-bottom:5rem}
main:focus{outline:none}
header nav{display:flex;align-items:center;gap:.125rem;min-height:3.75rem;overflow-x:auto;scrollbar-width:none}
header strong{margin-right:auto;padding-right:1.5rem;font-size:1rem;letter-spacing:-.01em;white-space:nowrap}
header a{display:inline-flex;align-items:center;min-height:var(--ctl);padding:0 .75rem;border-radius:var(--r2);color:var(--mut);text-decoration:none;white-space:nowrap;transition:background-color var(--t),color var(--t)}
header a:hover{color:var(--fg);background:var(--soft)}
header a[aria-current]{color:var(--fg);background:var(--soft)}
a{color:var(--acc);text-decoration-thickness:1px;text-underline-offset:.2em}
a:hover{color:var(--acc2);text-decoration-thickness:2px}
.skip{position:absolute;left:-999px;top:0;background:var(--acc);color:var(--accfg);padding:.5rem 1rem;z-index:9}
.skip:focus{left:0}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
h1,h2,h3{letter-spacing:-.015em;font-weight:650;overflow-wrap:anywhere;min-width:0}
h1,h2{text-wrap:balance}
h1{font-size:1.625rem;line-height:1.2;margin:0 0 .5rem}
h1:focus{outline:none}
h2{font-size:1.125rem;line-height:1.35;margin:2rem 0 .75rem}
h3{font-size:1rem;margin:1.5rem 0 .25rem}
p{margin:.75rem 0;max-width:68ch}
.hint{color:var(--mut);font-size:.875rem;margin:.25rem 0 .5rem}
.summary{color:var(--mut);margin:0}
.top{display:flex;flex-wrap:wrap;gap:1rem 2rem;align-items:center;justify-content:space-between;margin-bottom:1.5rem}
.top>*{min-width:0}
.id{font-weight:400;color:var(--mut)}
section{border:1px solid var(--line);border-radius:var(--r);background:var(--card);padding:1.25rem 1.5rem 1.5rem;margin:1.25rem 0}
section>h2:first-child{margin-top:0}
section.danger{border-color:var(--bad)}
details{border-top:1px solid var(--line);margin:0}
form>details:first-of-type{margin-top:1.5rem}
details[open]{padding-bottom:1.25rem}
summary{cursor:pointer;font-weight:600;padding:.75rem 0;transition:color var(--t)}
summary:hover{color:var(--acc)}
.wrap{overflow-x:auto;margin:1rem 0}
section>.wrap:last-child{margin-bottom:0}
section>.wrap:last-child tbody tr:last-child>*{border-bottom:0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.625rem 1.25rem .625rem 0;border-bottom:1px solid var(--line);vertical-align:middle;font-variant-numeric:tabular-nums}
thead th{font-weight:500;font-size:.875rem;color:var(--mut);white-space:nowrap}
tbody th{font-weight:600;position:sticky;left:0;background:inherit}
tbody tr{background:var(--bg);transition:background-color var(--t)}
section tbody tr{background:var(--card)}
tbody tr:hover{background:var(--soft)}
td:last-child,thead th:last-child{padding-right:0}
td.act,th.act{text-align:right}
code,pre{font-family:var(--mono);font-size:.875em}
label{display:block;font-weight:600;margin:1.25rem 0 .375rem}
label+.hint{margin-top:-.25rem}
input[type=text],input[type=number],select,textarea,input[type=file]{display:block;width:100%;max-width:36rem;min-height:var(--ctl);font:inherit;padding:.375rem .75rem;
border:1px solid var(--edge);border-radius:var(--r2);background:var(--bg);color:var(--fg);transition:border-color var(--t)}
input:hover,select:hover,textarea:hover{border-color:var(--fg)}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline-offset:-1px}
textarea{max-width:44rem;line-height:1.5}
input[type=checkbox],input[type=radio]{accent-color:var(--acc)}
.check{display:flex;gap:.625rem;align-items:center;font-weight:400;min-height:var(--ctl)}
.check input{width:1.125rem;height:1.125rem;flex:none}
button,.button{display:inline-flex;align-items:center;justify-content:center;min-height:var(--ctl);font:inherit;font-weight:600;padding:0 1rem;white-space:nowrap;
border-radius:var(--r2);border:1px solid var(--acc);background:var(--acc);color:var(--accfg);cursor:pointer;text-decoration:none;transition:background-color var(--t),border-color var(--t),color var(--t)}
button:hover,.button:hover{background:var(--acc2);border-color:var(--acc2);color:var(--accfg)}
button:active,.button:active{transform:translateY(1px)}
button.plain,.button.plain{background:var(--card);border-color:var(--line);color:var(--fg)}
button.plain:hover,.button.plain:hover{background:var(--soft);border-color:var(--edge);color:var(--fg)}
button.danger{background:transparent;border-color:var(--bad);color:var(--bad)}
button.danger:hover{background:var(--bad);border-color:var(--bad);color:var(--card)}
form>p:last-child{margin:1.5rem 0 0}
.msg{padding:.75rem 1rem;border-radius:var(--r);margin:1rem 0}
.msg ul{margin:.375rem 0 0;padding-left:1.2rem}
.err{background:var(--badbg);color:var(--bad)}
.good{background:var(--okbg);color:var(--ok)}
.note{background:var(--warnbg);color:var(--warn)}
.mut{background:var(--soft);color:var(--mut)}
pre{background:var(--soft);border-radius:var(--r2);padding:1rem;margin:1rem 0;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.off td{color:var(--mut)}
.have td:last-child{color:var(--ok);font-weight:600}
.inline{display:inline-flex}
tr.problem,section tr.problem{background:var(--badbg)}
.row{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.pill{display:inline-flex;align-items:center;padding:.0625rem .5625rem;border-radius:var(--r2);font-size:.8125rem;font-weight:600;white-space:nowrap}
.grid{display:grid;grid-template-columns:minmax(0,1.5fr) auto minmax(0,.7fr) minmax(9rem,1fr) auto;padding:0;margin:1.5rem 0;list-style:none;border:1px solid var(--line);border-radius:var(--r);background:var(--card);overflow:clip}
.co{display:grid;grid-template-columns:subgrid;grid-column:1/-1;align-items:center;gap:0 1.75rem;padding:1.125rem 1.25rem;transition:background-color var(--t)}
.co+.co{border-top:1px solid var(--line)}
.co:hover{background:var(--soft)}
.co:hover .mut{background:var(--card)}
.co p{margin:0}
.co h2{margin:0;font-size:1rem;letter-spacing:0}
.co .where{color:var(--mut);font-size:.875rem;overflow-wrap:anywhere}
.co .act{justify-content:flex-end;flex-wrap:nowrap}
.co .why{grid-column:1/-1;margin:.5rem 0 0}
.co .last{grid-column:5}
meter{display:block;width:100%;max-width:14rem;height:.375rem;margin-bottom:.375rem;border:0;border-radius:1rem;background:var(--line);appearance:none}
meter::-webkit-meter-bar{height:.375rem;border:0;border-radius:1rem;background:var(--line)}
meter::-webkit-meter-optimum-value{border-radius:1rem;background:var(--acc)}
meter::-moz-meter-bar{border-radius:1rem;background:var(--acc)}
.spend br{display:none}
.spend{font-size:.875rem;font-variant-numeric:tabular-nums}
.empty{padding:3rem 1.5rem;border:1px dashed var(--edge);border-radius:var(--r)}
.empty h2{margin-top:0}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:1rem 2rem;margin:1.5rem 0 0;padding:1.25rem 0 0;border-top:1px solid var(--line)}
dt{color:var(--mut);font-size:.875rem}
dd{margin:.125rem 0 0;overflow-wrap:anywhere}
.split{display:grid;grid-template-columns:11rem minmax(0,1fr);gap:2.5rem;align-items:start;margin-top:2rem}
.split section:first-child{margin-top:0}
.toc{position:sticky;top:5.25rem;display:grid;gap:.125rem}
.toc a{display:flex;align-items:center;min-height:var(--ctl);padding:0 .75rem;border-radius:var(--r2);color:var(--mut);text-decoration:none}
.toc a:hover{color:var(--fg);background:var(--soft)}
.switches{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,15rem),1fr));gap:0 1.5rem;border:0;padding:0;margin:1.5rem 0 0;min-width:0}
.switches legend{padding:0}
.narrow{max-width:46rem}
.choices{display:grid;gap:.75rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr));border:0;padding:0;margin:1.5rem 0 0;min-width:0}
.choices legend{font-weight:600;padding:0;margin-bottom:.5rem}
.choice{display:flex;gap:.75rem;align-items:flex-start;margin:0;padding:1rem;font-weight:400;cursor:pointer;border:1px solid var(--line);border-radius:var(--r);background:var(--card);transition:border-color var(--t)}
.choice:hover{border-color:var(--edge)}
.choice:has(input:checked){border-color:var(--acc);box-shadow:inset 0 0 0 1px var(--acc)}
.choice input{width:1.125rem;height:1.125rem;flex:none;margin:.2rem 0 0}
ol.steps{padding-left:1.25rem;max-width:68ch}
ol.steps li{margin:1rem 0;padding-left:.25rem}
.lone{max-width:34rem;margin:0 auto;padding:18vh 1.5rem}
@media (max-width:60rem){.grid{grid-template-columns:minmax(0,1fr) auto}.co{gap:.625rem 1rem}.co .last{grid-column:2}.co .act{justify-content:flex-start;flex-wrap:wrap;grid-column:1/-1}
.split{grid-template-columns:minmax(0,1fr);gap:1rem}.toc{position:static;display:flex;flex-wrap:wrap;margin-left:-.75rem}}
@media (max-width:54rem){header{position:static}header nav{flex-wrap:wrap;padding-top:.75rem;padding-bottom:.5rem}header strong{width:100%}header a{padding:0 .625rem;left:-.625rem;position:relative}html{scroll-padding-top:1rem}}
@media (max-width:40rem){body{font-size:1rem}header nav,main{padding-left:1rem;padding-right:1rem}main{padding-top:1.5rem}section{padding:1rem 1rem 1.25rem}.grid{grid-template-columns:minmax(0,1fr)}.co{padding:1rem}
form:not(.inline)>p:last-child>button{width:100%}
table:not(:has(th:nth-child(4))) thead{position:absolute;clip-path:inset(50%);height:1px;overflow:hidden}
table:not(:has(th:nth-child(4))) tbody tr{display:flex;flex-wrap:wrap;gap:.25rem .75rem;align-items:center;padding:.75rem 0;border-bottom:1px solid var(--line)}
table:not(:has(th:nth-child(4))) tbody tr>*{border:0;padding:0;overflow-wrap:anywhere;min-width:0}
table:not(:has(th:nth-child(4))) tbody th{flex:1 0 100%;position:static}
table:not(:has(th:nth-child(4))) tbody td:last-child{margin-left:auto}}
@media (pointer:coarse),(max-width:40rem){:root{--ctl:2.75rem}input,select,textarea{font-size:1rem!important}summary{min-height:2.75rem}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""


# ---------- pages ----------
def page(request, title, body, status=200, script=False):
    path = request.path
    nav = "".join(f'<a href="{href}"' + (' aria-current="page"' if href == path else ' aria-current="true"' if href == "/" and path.startswith("/c/") else "")
                  + f">{label}</a>" for href, label in NAV)
    text = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{e(title)} - Client admin</title><style>{CSS}</style></head><body>'
            f'<a class="skip" href="#main">Skip to the main content</a>'
            f'<header><nav aria-label="Main"><strong>Client admin</strong>{nav}</nav></header>'
            f'<main id="main" tabindex="-1">{body}</main>' + ('<script src="/app.js" defer></script>' if script else "") + '</body></html>')
    return web.Response(text=text, status=status, content_type="text/html")


def alert(lines):
    lines = [lines] if isinstance(lines, str) else [x for x in lines or () if x]
    if not lines:
        return ""
    if any("is busy" in x for x in lines):  # factory's per-company lock held by another command
        return ('<div role="alert" class="msg err"><strong>Another change to this company is running.</strong> This one did not go ahead. '
                'Wait for the other one to finish, then try again.</div>')
    items = "".join(f"<li>{e(x)}</li>" for x in lines)
    return f'<div role="alert" class="msg err"><strong>This did not work. Nothing was changed.</strong><ul>{items}</ul></div>'


def status_box(text, kind="good"):
    return f'<div role="status" class="msg {kind}">{e(text)}</div>' if text else ""


def form(request, action, inner, multipart=False, inline=False):
    enc = ' enctype="multipart/form-data"' if multipart else ""
    cls = ' class="inline"' if inline else ""
    return (f'<form method="post" action="{e(action)}"{enc}{cls}><input type="hidden" name="csrf" value="{e(request["csrf"])}">{inner}</form>')


def field(name, label, value="", hint="", kind="text", extra=""):
    hint_html = f'<p class="hint" id="{name}-hint">{e(hint)}</p>' if hint else ""
    described = f' aria-describedby="{name}-hint"' if hint else ""
    return (f'<label for="{name}">{e(label)}</label>{hint_html}'
            f'<input type="{kind}" id="{name}" name="{name}" value="{e(str(value))}"{described} {extra}>')


def textarea(name, label, value="", hint="", rows=6):
    hint_html = f'<p class="hint" id="{name}-hint">{e(hint)}</p>' if hint else ""
    described = f' aria-describedby="{name}-hint"' if hint else ""
    return (f'<label for="{name}">{e(label)}</label>{hint_html}'
            f'<textarea id="{name}" name="{name}" rows="{rows}"{described}>{e(value)}</textarea>')


def select(name, label, options, current, hint=""):
    opts = "".join(f'<option value="{e(v)}"{" selected" if v == current else ""}>{e(t)}</option>' for v, t in options)
    hint_html = f'<p class="hint" id="{name}-hint">{e(hint)}</p>' if hint else ""
    described = f' aria-describedby="{name}-hint"' if hint else ""
    return f'<label for="{name}">{e(label)}</label>{hint_html}<select id="{name}" name="{name}"{described}>{opts}</select>'


def first_line(error):
    return str(error).splitlines()[0] if str(error) else type(error).__name__


# ---------- jobs: every action that touches docker, the gateway or a file runs in a worker thread ----------
class Busy(Exception):
    pass


class Job:
    def __init__(self, title, back, kind, audit=None):
        self.id, self.title, self.back, self.kind, self.audit = secrets.token_urlsafe(9), title, back, kind, audit
        self.state, self.output, self.error, self.done = "working", "", "", threading.Event()


def audit(root, command, cid, outcome, summary=""):
    """One line in data/audit.jsonl for something done from this page. summary: names and counts only, never a secret value."""
    factory.audit_event(root, "admin", command, cid, outcome, summary)


def start_job(title, fn, back="/", kind="", audit_as=None):
    """Run fn() in a thread with factory's printed text captured. One at a time; raises Busy if one is running.
    audit_as = (root, command, company id or None, summary): the result is written to the audit log."""
    if not ACTION_LOCK.acquire(blocking=False):
        if audit_as:
            audit(audit_as[0], audit_as[1], audit_as[2], "refused", "another action was still running")
        raise Busy
    job = Job(title, back, kind, audit_as)
    JOBS[job.id] = job
    for old in list(JOBS)[:-30]:
        JOBS.pop(old, None)

    def work():
        buffer = io.StringIO()
        outcome, summary = "ok", (job.audit[3] if job.audit else "")
        try:
            with contextlib.redirect_stdout(buffer):
                code = fn()
            job.state = "problems" if isinstance(code, int) and code else "done"
            outcome = "failed" if job.state == "problems" else "ok"
        except factory.Refused as error:
            job.state, job.error, outcome, summary = "failed", str(error), "refused", first_line(error)
        except Exception as error:
            traceback.print_exc(file=sys.__stderr__)
            job.state, job.error = "failed", f"unexpected error ({type(error).__name__}); the window running admin.py has the details"
            outcome, summary = "failed", type(error).__name__
        finally:
            if job.audit:
                audit(job.audit[0], job.audit[1], job.audit[2], outcome, summary)
            job.output = buffer.getvalue()
            job.done.set()
            ACTION_LOCK.release()

    threading.Thread(target=work, daemon=True).start()
    return job


async def go(job):
    await asyncio.to_thread(job.done.wait, 3)  # quick actions are finished by the time the page opens
    raise web.HTTPSeeOther(f"/job/{job.id}")


def busy_page(request):
    return page(request, "Busy", "<h1>Another action is still running</h1>"
                + alert("Only one action runs at a time. Wait for the running one to finish, then try again. Nothing was changed.")
                + '<p><a class="button" href="/">Back to companies</a></p>', 409)


def next_steps_html(request, cid):
    """After a company was made: what is left to do, as buttons."""
    try:
        cfg = factory.load(request.app["root"], cid)
    except factory.Refused:
        return ""
    host, provider = cfg["hostname"], cfg["auth"]["provider"]
    link = "" if private_why(cfg) else ' Or let this page do it: <a href="/addresses">Web addresses</a>.'
    steps = [f"<li>Point <strong>{e(host)}</strong> at the assistant in your Cloudflare tunnel (the exact line is under &quot;What happened&quot;).{link}</li>",
             f'<li>Check that it opens. {open_link(cfg)}</li>']
    if provider != "dev":
        steps.append("<li>Get the welcome note for the staff and send it to them. "
                     + form(request, f"/c/{cid}/do/welcome", '<button type="submit" class="plain">Welcome note</button>', inline=True) + "</li>")
    if provider == "clerk":
        steps.append(f'<li>Send the sign-in invitations from the People section. <a class="button plain" href="/c/{e(cid)}#people">Go to People</a></li>')
    return '<h2>Next steps</h2><ol class="steps">' + "".join(steps) + "</ol>"


async def job_page(request):
    job = JOBS.get(request.match_info["jid"])
    if not job:
        raise web.HTTPNotFound()
    # A finished job puts focus on the heading; a working one never moves focus (the tiny /app.js reloads once the state changes).
    body = f"<h1>{e(job.title)}</h1>" if job.state == "working" else f'<h1 tabindex="-1" autofocus>{e(job.title)}</h1>'
    if job.state == "working":
        body += (f'<div data-poll="/job/{e(job.id)}/state" data-state="working">'
                 + status_box("Working... this page updates by itself. Without JavaScript, press Check again. This can take a few minutes.", "note")
                 + f'<p><a class="button" href="/job/{e(job.id)}">Check again</a></p></div>')
    elif job.state == "done":
        body += status_box("Finished.")
    elif job.state == "problems":
        body += '<div role="alert" class="msg err"><strong>Finished, but something needs your attention.</strong> Read the text below.</div>'
    else:
        body += alert(job.error.splitlines() or ["unknown error"]).replace("Nothing was changed.", "Read the reason and the next step below.")
    copy = False
    if job.state == "done" and job.kind == "new" and job.audit:
        body += next_steps_html(request, job.audit[2])
    if job.state != "working" and job.output.strip():
        if job.kind == "welcome" and job.state == "done":
            copy = True
            body += (textarea("note", "Welcome note for the client's staff", job.output.strip(), rows=16,
                              hint="Press the Copy button, or click in the box, press Ctrl+A, then Ctrl+C. Paste it into an email.").replace("<textarea", "<textarea readonly")
                     + '<p><button type="button" hidden data-copy="note">Copy the note</button> <span role="status" id="copied"></span></p>')
        else:
            pre = f"<pre>{e(job.output.strip())}</pre>"
            body += f"<details><summary>What happened</summary>{pre}</details>" if job.kind == "new" and job.state == "done" else f"<h2>What happened</h2>{pre}"
    body += f'<p><a class="button plain" href="{e(job.back)}">Back</a> <a class="button plain" href="/">All companies</a></p>'
    return page(request, job.title, body, script=copy or job.state == "working")


async def job_state(request):
    job = JOBS.get(request.match_info["jid"])
    if not job:
        raise web.HTTPNotFound()
    return web.json_response({"state": job.state})


async def app_js(request):
    return web.Response(text=APP_JS, content_type="text/javascript")


# ---------- security ----------
# Referrer-Policy is same-origin, not no-referrer: with no-referrer a browser sends "Origin: null" with every form, and check_request refuses it.
@web.middleware
async def guard(request, handler):
    try:
        response = await check_request(request, handler)
    except web.HTTPException as stop:
        response = stop
    response.headers.update({"Content-Security-Policy": CSP, "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "same-origin", "Cache-Control": "no-store"})
    if isinstance(response, web.HTTPException):
        raise response
    return response


def refuse(why, status=403):
    return web.Response(status=status, content_type="text/html",
                        text=f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Refused</title>'
                             f'<style>{CSS}</style></head><body><main class="lone"><h1>Refused</h1><p role="alert">{e(why)}</p></main></body></html>')


async def check_request(request, handler):
    if request.headers.get("Host") != NETLOC:  # DNS rebinding: a hostile name that points at 127.0.0.1
        return refuse("Wrong Host header.", 421)
    if request.method not in ("GET", "POST"):
        return refuse("Method not allowed.", 405)
    app = request.app
    token = request.query.get("t")
    if request.path == "/" and request.method == "GET" and token is not None:
        expected = app["token"]
        if expected and hmac.compare_digest(token.encode(), expected.encode()):
            app["token"] = None  # the printed address works once
            sid = secrets.token_urlsafe(32)
            app["sessions"][sid] = secrets.token_urlsafe(32)
            reply = web.HTTPSeeOther("/")
            reply.set_cookie(COOKIE, sid, httponly=True, samesite="Strict", path="/")
            return reply
        return refuse("That address is not valid (or was already used). Start admin.py again and use the new address it prints.")
    csrf = app["sessions"].get(request.cookies.get(COOKIE, ""))
    if csrf is None:
        return refuse("Not signed in. Open the address that admin.py printed in the window where you started it.")
    request["csrf"] = csrf
    if request.method == "POST":
        if request.headers.get("Origin") != ORIGIN:  # a form on another website
            return refuse("Wrong Origin.")
        data = await request.post()
        if not hmac.compare_digest(str(data.get("csrf", "")).encode(), csrf.encode()):
            return refuse("The form is out of date or not from this page. Go back, reload the page and try again.")
    return await handler(request)


# ---------- helpers ----------
def known(request):
    cid = request.match_info["id"]
    if not re.fullmatch(factory.CLIENT_ID, cid) or not (request.app["root"] / "clients" / cid / "client.yml").is_file():
        raise web.HTTPNotFound()
    return cid


@contextlib.contextmanager
def exclusive():
    if not ACTION_LOCK.acquire(blocking=False):
        raise Busy
    try:
        yield
    finally:
        ACTION_LOCK.release()


def open_link(cfg, label="Open assistant"):
    return (f'<a class="button plain" href="https://{e(cfg["hostname"])}" target="_blank" rel="noopener" aria-label="{label} for {e(cfg["name"])} (opens a new tab)">'
            f"{label}</a>")


def pill(text, kind):
    return f'<span class="pill {kind}">{e(text)}</span>'


def private_why(cfg):
    """'' for a company that may get a public address, else the pill text saying why it stays private. factory decides which."""
    why = factory.tunnel_private(cfg)
    return f"{why[0].upper()}{why[1:]}, stays private" if why else ""


def tunnel_info(root):
    """(state, problem): factory.tunnel_state costs a docker call, so only the pages about addresses ask. Never raises Refused."""
    try:
        return factory.tunnel_state(root), ""
    except factory.Refused as error:
        return None, first_line(error)


def address_pill(cfg, tunnel):
    why = private_why(cfg)
    if why:
        return pill(why, "mut")
    if tunnel is None:
        return pill("Not known", "note")
    return pill("Connected", "good") if cfg["hostname"].lower() in tunnel["hosts"] else pill("Not connected", "note")


def state_pill(state):
    return pill(state_word(state), PILLS.get(state.split(":")[0], "note"))


def app_word(cfg):
    return "Chat" if factory.app_of(cfg) == "librechat" else "Agent"


def state_word(state):
    return STATE_WORDS.get(state.split(":")[0], state.split(":")[0].capitalize())


# ---------- companies ----------
def companies_data(root):
    ids = sorted(p.parent.name for p in root.glob("clients/*/client.yml"))
    notes, states = [], None
    if ids:
        try:
            states = factory.container_states("fac-")
        except factory.Refused as error:
            notes.append(f"Could not ask the docker host: {first_line(error)}")

    def one(cid):
        try:
            cfg = factory.load(root, cid)
        except factory.Refused as error:
            return {"id": cid, "state": f"invalid: {first_line(error)}", "port": None, "cfg": None}
        try:
            state, port = factory.status(root, cid, states) if states is not None else ("unknown", factory.saved_port(root, cid))
        except factory.Refused as error:
            state, port = f"unknown: {first_line(error)}", None
        return {"id": cid, "state": state, "port": port, "cfg": cfg}

    with ThreadPoolExecutor(max_workers=4) as pool:  # ponytail: same limit as factory list (sshd MaxStartups)
        rows = list(pool.map(one, ids))
    vks = None
    if any(r["cfg"] and r["cfg"]["ai"]["connector"] == "gateway" for r in rows):
        try:
            with factory.gateway_api(root) as api:
                vks = {v["name"]: v for v in factory.list_vks(api)}
        except factory.Refused as error:
            notes.append(f"Spending is not shown: {first_line(error)}")
    return rows, vks, notes


def spend_html(cfg, vks):
    """'$3.20 of $50' with a bar (the text says it all; the bar is only a picture of it)."""
    ai = cfg["ai"]
    budget = ai.get("monthly_budget")
    if not budget:
        return "No monthly budget set"
    if ai["connector"] != "gateway":
        return f"Budget ${budget:g} (not enforced)"
    budgets = ((vks or {}).get(factory.vk_name(cfg["id"])) or {}).get("budgets") or []
    if vks is None or not budgets:
        return f"Spend not known, budget ${budget:g}"
    spent, limit = float(budgets[0].get("current_usage", 0)), float(budgets[0].get("max_limit", budget))
    return (f'<meter min="0" max="{limit:g}" value="{min(spent, limit):g}" aria-label="Spent this month">{spent:.2f}</meter>'
            f'<br>${spent:.2f} of ${limit:g} this month')


def people_text(cfg):
    n, d = len(cfg["auth"].get("allowed_emails", [])), len(cfg["auth"].get("allowed_domains", []))
    return f"{n} {'person' if n == 1 else 'people'}" + (f" and {d} whole {'domain' if d == 1 else 'domains'}" if d else "")


def card(request, r, vks):
    """One company, one line: who it is, its state, people, money, what to do."""
    cfg, cid = r["cfg"], r["id"]
    detail = f'<p class="hint why">{e(r["state"].split(":", 1)[1].strip())}</p>' if ":" in r["state"] else ""
    if not cfg:
        return (f'<li class="co"><h2>{e(cid)}</h2><p class="row">{state_pill("invalid")}</p><p class="row act last"><a class="button plain" href="/c/{e(cid)}">Manage</a></p>{detail}</li>')
    start = form(request, f"/c/{cid}/do/start", f'<button type="submit" aria-label="Start {e(cfg["name"])}">Start</button>', inline=True) if r["state"] == "stopped" else ""
    return (f'<li class="co"><div><h2>{e(cfg["name"])}</h2><p class="where">{e(cfg["hostname"])}</p></div>'
            f'<p class="row">{pill(app_word(cfg), "mut")}{state_pill(r["state"])}</p>'
            f'<p>{e(people_text(cfg))}</p><p class="spend">{spend_html(cfg, vks)}</p>'
            f'<div class="row act">{start}{open_link(cfg)}<a class="button plain" href="/c/{e(cid)}" aria-label="Manage {e(cfg["name"])}">Manage</a></div>{detail}</li>')


async def home(request):
    rows, vks, notes = await asyncio.to_thread(companies_data, request.app["root"])
    missing = alert(notes).replace("This did not work. Nothing was changed.", "Some information is missing.")
    if not rows:
        body = ("<h1>Companies</h1>" + missing + '<div class="empty"><h2>No companies yet</h2><p>A company is an AI assistant set up for one of your clients. '
                 'It takes a few minutes and only a few answers.</p><p><a class="button" href="/new">Add the first company</a></p></div>')
    else:
        running = sum(r["state"] == "running" for r in rows)
        attention = sum(r["state"].split(":")[0] not in ("running", "stopped") for r in rows)
        body = (f'<div class="top"><div><h1>Companies</h1><p class="summary">{len(rows)} {"company" if len(rows) == 1 else "companies"}, {running} running, '
                 f'{attention} {"needs" if attention == 1 else "need"} attention.</p></div><a class="button" href="/new">Add a company</a></div>'
                + missing + f'<ul class="grid">{"".join(card(request, r, vks) for r in rows)}</ul>')
    return page(request, "Companies", body)


# ---------- new company ----------
NEW_FIELDS = ("app", "preset", "id", "name", "contact", "hostname", "auth", "connector", "model", "monthly_budget", "key_ref", "base_url", "people",
              "cf_team_domain", "cf_aud", "clerk_publishable_key", "clerk_secret_ref")
ADVANCED = re.compile(r"ai\.|preset|model|budget|key_ref|base_url|connector|short id|\bid\b", re.I)
CLOUDFLARE, CLERK = re.compile(r"cloudflare|team_domain|\baud\b", re.I), re.compile(r"clerk", re.I)
STARTERS_HINT = "One question per line, 1 to 4 lines, at most 120 characters each. Leave empty to use the standard ones."


def auth_choices():
    return ["clerk", "cloudflare-access"] + (["dev"] if os.environ.get("FACTORY_ALLOW_DEV_AUTH") == "1" else [])


def preset_hints(root):
    """[(name, 'tone ...; switched off: ...')] for the New company form."""
    out = []
    for name in factory.list_presets(root):
        try:
            p = factory.load_preset(root, name)
        except factory.Refused:
            out.append((name, "this preset is not valid and cannot be used"))
            continue
        off = sorted(FEATURE_WORDS.get(k, k) for k, v in (p.get("features") or {}).items() if v is False)
        out.append((name, "; ".join([f"tone: {p['tone']}" if "tone" in p else "standard tone", f"switched off: {', '.join(off)}" if off else "nothing switched off",
                                     *(["lock-down off"] if p.get("lockdown") is False else [])])))
    return out


def new_defaults(root):
    """What the form starts with. Only public values and NAMES are read from .env: never a secret's value."""
    d = {"app": "librechat", "auth": "clerk", "connector": "gateway"}
    try:
        if "general-assistant" in factory.list_presets(root):
            factory.load_preset(root, "general-assistant")
            d["preset"] = "general-assistant"
        env = {**factory.read_env_file(root / ".env"), **os.environ}
    except factory.Refused:
        env = dict(os.environ)
    pk, name = env.get("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY", ""), "CLERK_SECRET_KEY"
    used = set()
    for other in root.glob("clients/*/client.yml"):  # factory.check_refs refuses a name another company uses
        try:
            used |= factory.refs(yaml.safe_load(factory.read_utf8(other)) or {})
        except (yaml.YAMLError, OSError, factory.Refused, AttributeError, TypeError):
            continue
    if re.fullmatch(r"pk_test_\S+", pk) and env.get(name) and name not in used:
        d |= {"clerk_publishable_key": pk, "clerk_secret_ref": name}
    for other in sorted(root.glob("clients/*/client.yml"), key=lambda p: p.stat().st_mtime, reverse=True):  # the contact of the newest company that has one
        try:
            contact = (yaml.safe_load(factory.read_utf8(other)) or {})["settings"]["contact"]
        except (yaml.YAMLError, OSError, factory.Refused, KeyError, TypeError):
            continue
        if isinstance(contact, str) and contact:
            d["contact"] = contact
            break
    return d


def choice(value, title, text, checked, extra=""):
    return (f'<label class="choice" for="app_{value}"><input type="radio" id="app_{value}" name="app" value="{value}"{" checked" if checked else ""}>'
            f'<span><strong>{e(title)}</strong>{extra}<br><span class="hint">{e(text)}</span></span></label>')


def new_form(request, values=None, errors=None, status=200):
    root = request.app["root"]
    v = {k: "" for k in NEW_FIELDS} | {"app": "librechat", "auth": "clerk", "connector": "gateway"} | (values if values is not None else new_defaults(root))
    for name in ("key_ref", "clerk_secret_ref"):  # these hold NAMES; if someone pasted a real key, never write it back into a page
        if not re.fullmatch(factory.ENV_NAME, v[name]):
            v[name] = ""
    if not v["clerk_publishable_key"].startswith("pk_test_"):
        v["clerk_publishable_key"] = ""
    errors = [x for x in errors or () if x]
    text = "\n".join(errors)
    auth_options = [o for o in (("clerk", "Clerk (sign-in by email invitation)"), ("cloudflare-access", "Cloudflare Access"), ("dev", "dev (testing only)"))
                    if o[0] in auth_choices()]
    connector_options = [("", "Same as the preset (if you chose one)")] + [(c, c + (" (recommended: your shared gateway)" if c == "gateway" else ""))
                                                                          for c in factory.CONNECTORS]
    hints = preset_hints(root)
    preset_list = ('<ul class="hint" id="preset-list">' + "".join(f"<li><strong>{e(n)}</strong>: {e(t)}</li>" for n, t in hints) + "</ul>") if hints else ""
    clerk_open = " open" if CLERK.search(text) or (v["auth"] == "clerk" and not (v["clerk_publishable_key"] and v["clerk_secret_ref"])) else ""
    cf_open = " open" if CLOUDFLARE.search(text) or v["auth"] == "cloudflare-access" else ""
    adv_open = " open" if ADVANCED.search(text) else ""
    inner = ('<fieldset class="choices"><legend>What kind of assistant?</legend>'
             + choice("librechat", "Chat assistant (LibreChat)", "Fast, like ChatGPT. Every person has a private account.", v["app"] != "hermes",
                      ' <span class="pill good">Recommended</span>')
             + choice("hermes", "Working agent (Hermes)", "Can use tools and files. The whole company shares one account. Slower, and uses far more AI budget.",
                      v["app"] == "hermes") + "</fieldset>"
             + field("name", "Company name", v["name"], "What the company's staff see.", extra="required")
             + field("hostname", "Web address (hostname)", v["hostname"], "e.g. client-a.yourdomain.com", extra="required")
             + textarea("people", "People who may sign in (email addresses)", v["people"], "One per line, or separated by commas.", 4)
             + select("auth", "How staff sign in", auth_options, v["auth"])
             + field("contact", "Contact for staff who are refused", v["contact"], "e.g. help@youragency.com (optional)")
             + f'<details{clerk_open}><summary>Clerk sign-in settings</summary>'
             + field("clerk_publishable_key", "Clerk publishable key (Clerk only)", v["clerk_publishable_key"], "Starts with pk_test_. This one is not secret.")
             + field("clerk_secret_ref", "Name of the setting that holds the Clerk secret key (Clerk only)", v["clerk_secret_ref"],
                     "A name such as CLERK_SECRET_KEY. Put the secret itself in .env, never here.") + "</details>"
             + f'<details{cf_open}><summary>Cloudflare Access settings</summary>'
             + field("cf_team_domain", "Cloudflare team domain (Cloudflare Access only)", v["cf_team_domain"], "e.g. https://myteam.cloudflareaccess.com")
             + field("cf_aud", "Cloudflare AUD tag (Cloudflare Access only)", v["cf_aud"]) + "</details>"
             + f'<details{adv_open}><summary>Advanced settings</summary>'
             + field("id", "Short id", v["id"], "Optional. Lowercase letters, digits and dashes. Left empty, it is made from the company name. It cannot be changed later.")
             + select("preset", "Start from a preset", [("", "None")] + [(n, n) for n, _ in hints], v["preset"],
                      "A preset fills in the tone, model and budget for you. Anything you type here wins over the preset.") + preset_list
             + select("connector", "Where the AI model comes from", connector_options, v["connector"])
             + field("model", "Model", v["model"], "For the gateway: provider/model, e.g. anthropic/claude-sonnet-4-5. Leave empty to use the preset's.")
             + field("monthly_budget", "Monthly budget in US dollars", v["monthly_budget"], "Above 0 for the gateway. Leave empty to use the preset's.", kind="number",
                     extra='min="0" step="any"')
             + field("key_ref", "Name of the setting that holds the model key (not for the gateway)", v["key_ref"],
                     "A name such as CLIENT_A_MODEL_KEY. The key itself goes in .env.")
             + field("base_url", "Model service address (openai-compatible and byo only)", v["base_url"], "e.g. https://your-gateway.example/v1") + "</details>"
             + '<p><button type="submit">Create the company</button></p>')
    body = ('<div class="narrow"><h1>New company</h1>' + alert(errors) + "<p>This writes the company's settings and starts it. A chat assistant is ready in under a minute, a working agent in one or two.</p>"
            + form(request, "/new", inner) + "</div>")
    return page(request, "New company", body, status)


async def new_get(request):
    return new_form(request)


def namespace(v, emails, cid):
    blank = lambda k: v[k] or None
    return Namespace(id=cid, name=v["name"], contact=v["contact"], hostname=v["hostname"], auth=v["auth"], connector=blank("connector"), app=v["app"],
                     preset=blank("preset"), model=blank("model"), key_ref=blank("key_ref"), base_url=blank("base_url"), cf_team_domain=blank("cf_team_domain"),
                     cf_aud=blank("cf_aud"), clerk_publishable_key=blank("clerk_publishable_key"), clerk_secret_ref=blank("clerk_secret_ref"),
                     clerk_jwt_key_ref=None, monthly_budget=v["budget"], allow_email=emails, allow_domain=None,
                     no_lockdown=False)  # new companies start locked (staff cannot change the agent's settings)


def draft_config(a, preset=None):
    """The client.yml factory._new_client would write for these answers (same shape and key order), to check it before anything is created.
    preset: what the chosen preset sets; what the owner filled in wins (the same rule as factory._new_client)."""
    preset = preset or {}
    chat = a.app == "librechat"
    connector, model = a.connector or preset.get("connector"), a.model or preset.get("model")
    budget = a.monthly_budget if a.monthly_budget is not None else preset.get("monthly_budget")
    auth = {"provider": a.auth, "allowed_emails": a.allow_email}
    if a.cf_team_domain or a.cf_aud:
        auth["cloudflare"] = {"team_domain": a.cf_team_domain, "aud": a.cf_aud}
    if a.clerk_publishable_key or a.clerk_secret_ref:
        auth["clerk"] = {"publishable_key": a.clerk_publishable_key, "secret_key_ref": a.clerk_secret_ref}
    ai = {"connector": connector, "model": model, **({"key_ref": a.key_ref} if a.key_ref else {}),
          **({"monthly_budget": budget} if budget is not None else {})}
    if a.base_url:
        ai["base_url"] = a.base_url
    version = {"librechat_version": list(librechat.IMAGES)[-1]} if chat else {"hermes_version": list(factory.HERMES_IMAGES)[-1]}
    return {"id": a.id, "name": a.name, **version, "hostname": a.hostname, "auth": auth, "ai": ai, "egress_allow": [], "skills": [],
            "settings": {"tone": preset.get("tone", "Plain, friendly and brief."), **({"contact": a.contact} if a.contact else {}),
                         **({"lockdown": True} if chat or preset.get("lockdown", True) else {}),
                         **({"starters": preset["starters"]} if chat and "starters" in preset else {})},
            **({"features": preset["features"]} if "features" in preset and not chat else {}), **({"custom": preset["custom"]} if "custom" in preset else {})}


def candidate_ids(name):
    """Ids made from a company name: lowercase letters, digits, dashes, at most 31 characters; then -2, -3 ... Nothing for a name with no usable letter."""
    base = re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower())[:31].strip("-")
    if base:
        yield base
        for n in range(2, 100):
            yield base[:31 - len(f"-{n}")].rstrip("-") + f"-{n}"


def pick_id(root, v, emails, preset):
    """(id, resume, problem). An id typed by the owner is used as is; else one is made from the name. An earlier attempt that did not
    finish (marker file) is resumed when the answers are the same; any other existing company is never touched."""
    typed = v["id"]
    if typed and not re.fullmatch(factory.CLIENT_ID, typed):
        return typed, False, f"The short id must be lowercase letters, digits and dashes, at most 31 characters (it must match {factory.CLIENT_ID})."
    for cid in [typed] if typed else candidate_ids(v["name"]):
        folder = root / "clients" / cid
        if not folder.exists():
            return cid, False, None
        saved = folder / "client.yml"
        if saved.is_file() and (factory.client_dir(root, cid) / "creating").is_file() and (
                typed or factory.read_utf8(saved) == yaml.safe_dump(draft_config(namespace(v, emails, cid), preset), sort_keys=False)):
            return cid, True, None
        if typed:
            return cid, False, f"A company with the id '{cid}' already exists. Choose another id, or leave the id empty."
    return None, False, ("No short id could be made from the company name. Open Advanced settings and type one: lowercase letters, digits and dashes, "
                         "for example client-a.")


async def new_post(request):
    root = request.app["root"]
    data = await request.post()
    v = {k: str(data.get(k, "")).strip() for k in NEW_FIELDS}
    v["app"] = v["app"] or "librechat"
    errors, preset, resume = [], {}, False
    if v["app"] not in ("librechat", "hermes"):
        errors.append("Choose the kind of assistant: chat or working agent.")
    if v["preset"]:
        if v["preset"] not in factory.list_presets(root):
            errors.append("Choose a preset from the list (or None).")
        else:
            try:
                preset = factory.load_preset(root, v["preset"])
            except factory.Refused as error:
                errors += str(error).splitlines()
    if not v["name"]:
        errors.append("Enter the company name.")
    if not v["hostname"]:
        errors.append("Enter the web address, for example client-a.yourdomain.com.")
    if v["auth"] not in auth_choices():
        errors.append("Choose how staff sign in from the list.")
    if v["connector"] not in factory.CONNECTORS and not (v["connector"] == "" and preset.get("connector")):
        errors.append("Choose where the AI model comes from from the list (Advanced settings).")
    if not v["model"] and not preset.get("model"):
        errors.append("Enter the model in Advanced settings (or choose a preset that sets one).")
    v["budget"] = None
    if v["monthly_budget"]:
        try:
            v["budget"] = float(v["monthly_budget"])
            if not math.isfinite(v["budget"]):
                v["budget"] = None
                errors.append("The monthly budget must be a finite number (not inf or nan).")
        except ValueError:
            errors.append("The monthly budget must be a number, for example 50.")
    emails, problems = invites.parse_people(v["people"])
    errors += problems
    if not emails and not problems:
        errors.append("Add at least one email address of a person who may sign in.")
    cid = v["id"]
    try:
        cid, resume, problem = pick_id(root, v, emails, preset)
    except factory.Refused as error:
        cid, problem = None, first_line(error)
    if problem:
        errors.append(problem)
    if not errors:
        b = dict(v)  # only the sign-in kind chosen counts: the other kind's boxes are ignored
        for keys, kind in ((("cf_team_domain", "cf_aud"), "cloudflare-access"), (("clerk_publishable_key", "clerk_secret_ref"), "clerk")):
            b.update({k: "" for k in keys} if v["auth"] != kind else {})
        a = namespace(b, emails, cid)
        try:
            cfg = draft_config(a, preset)
            with tempfile.TemporaryDirectory() as tmp:  # the same check factory.load makes, on a temp copy
                copy = Path(tmp)
                (copy / "clients" / a.id).mkdir(parents=True)
                (copy / "clients" / a.id / "client.yml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
                factory.check_refs(root, factory.load(copy, a.id))
            if resume and factory.read_utf8(root / "clients" / a.id / "client.yml") != yaml.safe_dump(cfg, sort_keys=False):
                errors.append(f"A company with the id '{a.id}' already exists and its settings differ from these answers (an earlier attempt did not "
                              "finish: enter the same answers again, or remove it first).")
        except factory.Refused as error:
            errors += str(error).splitlines()
    if errors:
        audit(root, "new-client", cid if cid and re.fullmatch(factory.CLIENT_ID, cid) else None, "refused", f"{len(errors)} problem(s) with the form")
        return new_form(request, v, errors, 422)
    try:
        job = start_job(f"Creating {cid}", lambda: factory.new_client(root, a), f"/c/{cid}", "new",
                        (root, "new-client", cid, f"{v['app']}, preset {v['preset']}" if v["preset"] else f"{v['app']}, no preset"))
    except Busy:
        return busy_page(request)
    return await go(job)


# ---------- one company ----------
def custom_text(cfg):
    custom = cfg.get("custom") or {}
    company = "\n".join(f"{k} = {val}" for k, val in (custom.get("company") or {}).items())
    people = "\n".join(f"{who} | {k} = {val}" for who, items in (custom.get("people") or {}).items() for k, val in items.items())
    return company, people


def parse_pairs(text, with_person):
    """'key = value' lines (people: 'email | key = value') -> (value, problems with line numbers)."""
    out, problems = {}, []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        who, bar, rest = line.partition("|") if with_person else ("", "|", line)
        key, eq, val = rest.partition("=")
        if not (bar and eq and key.strip() and (who.strip() or not with_person)):
            problems.append(f"line {n}: write it as " + ("'email | name = value'" if with_person else "'name = value'"))
        elif with_person:
            out.setdefault(who.strip().lower(), {})[key.strip()] = val.strip()
        else:
            out[key.strip()] = val.strip()
    return out, problems


def tri(name, label, current, on, off):
    cur = "on" if current is True else "off" if current is False else ""
    return select(name, label, (("", "Standard setting"), ("on", on), ("off", off)), cur)


def access_section(request, cid, cfg):
    """Hermes only: what the agent may do, and the lock-down."""
    props = factory.SCHEMA["properties"]
    has_lock = "lockdown" in props["settings"].get("properties", {})
    if "features" not in props and not has_lock:
        return ""
    inner = '<input type="hidden" name="group" value="access">'
    if has_lock:
        inner += tri("lockdown", "Lock-down: can staff change the assistant's own settings?", cfg["settings"].get("lockdown"),
                     "Locked: staff cannot open the assistant's settings", "Open: staff can change the assistant's settings")
    if "features" in props:
        inner += '<fieldset class="switches"><legend><strong>What the assistant may do</strong></legend>'
        for name in tuple(props["features"].get("properties") or FEATURE_NAMES):
            inner += "<div>" + tri(f"feat_{name}", FEATURE_WORDS.get(name, name), (cfg.get("features") or {}).get(name), "On", "Off") + "</div>"
        inner += "</fieldset>"
    return ('<section id="access"><h2>What the assistant may do</h2><p class="hint">Lock-down means staff cannot open or change the assistant\'s own settings. '
            'Press Restart afterwards to apply.</p>' + form(request, f"/c/{cid}/settings", inner + '<p><button type="submit">Save</button></p>') + "</section>")


def custom_section(request, cid, cfg, values):
    if "custom" not in factory.SCHEMA["properties"]:
        return ""
    company, people = values.get("custom_company"), values.get("custom_people")
    if company is None or people is None:
        company, people = custom_text(cfg)
    inner = ('<input type="hidden" name="group" value="custom">' + textarea("custom_company", "Your own settings for this company", company, "One per line: name = value", 4)
             + ("" if factory.app_of(cfg) == "librechat" else textarea(  # LibreChat refuses them: every person's assistant would know everyone's
                 "custom_people", "Your own settings for single people", people, "One per line: email | name = value. The whole company can ask the assistant about them.", 4))
             + '<p><button type="submit">Save custom settings</button></p>')
    return '<section id="custom"><h2>Custom settings</h2>' + form(request, f"/c/{cid}/settings", inner) + "</section>"


def notice_box(request, cid, notice):
    if notice != "saved":
        return ""
    return ('<div role="status" class="msg good"><div class="row"><span>' + e(MESSAGES["saved"]) + "</span>"
            + form(request, f"/c/{cid}/do/restart", '<button type="submit">Restart now to apply</button>', inline=True) + "</div></div>")


def company_view(request, cid, errors=None, notice="", values=None, status=200):
    root = request.app["root"]
    values = values or {}
    try:
        cfg = factory.load(root, cid)
    except factory.Refused as error:
        body = (f"<h1>{e(cid)}</h1>" + alert(["client.yml is not valid:"] + str(error).splitlines()).replace("Nothing was changed.", "")
                + '<section class="danger"><h2>Remove this company</h2>' + remove_form(request, cid) + "</section>")
        return page(request, cid, body, status)
    ai, auth = cfg["ai"], cfg["auth"]
    chat, gateway = factory.app_of(cfg) == "librechat", ai["connector"] == "gateway"
    state, port, state_note = None, None, ""
    try:
        state, port = factory.status(root, cid)
        state_note = f'<p class="hint">{e(state.split(":", 1)[1].strip())}</p>' if ":" in state else ""
    except factory.Refused as error:
        state_note = alert(["Could not read the state:", first_line(error)]).replace("Nothing was changed.", "")
    budget = ai.get("monthly_budget")
    tunnel, tunnel_problem = tunnel_info(root)
    public = (f'<span class="row">{address_pill(cfg, tunnel)}'
              + ('' if private_why(cfg) or (tunnel and cfg["hostname"].lower() in tunnel["hosts"]) else ' <a href="/addresses">Connect it</a>') + "</span>"
              + (f'<span class="hint">Could not check the public address: {e(tunnel_problem)}</span>' if tunnel_problem else ""))
    welcome = form(request, f"/c/{cid}/do/welcome", '<button type="submit" class="plain">Welcome note</button>', inline=True) if auth["provider"] != "dev" else ""
    go_button = (form(request, f"/c/{cid}/do/start", '<button type="submit">Start</button>', inline=True) if state == "stopped"
                 else form(request, f"/c/{cid}/do/restart", '<button type="submit" class="plain">Restart</button>', inline=True))
    body = (f"<div class=\"top\"><div><h1>{e(cfg['name'])} <span class=\"id\">({e(cid)})</span></h1>"
            f'<p class="row">{pill(app_word(cfg), "mut")}{state_pill(state) if state else ""}</p></div>'
            f'<div class="row">{welcome}{go_button}{open_link(cfg)}</div></div>{state_note}'
            + notice_box(request, cid, notice) + alert(errors)
            + "<dl>" + "".join(f"<div><dt>{label}</dt><dd>{text}</dd></div>" for label, text in (
                ("Address", f'<a href="https://{e(cfg["hostname"])}" target="_blank" rel="noopener">https://{e(cfg["hostname"])}</a>'), ("Public address", public),
                ("Sign-in", e(auth["provider"])), ("Model", f'{e(ai["model"])} via {e(ai["connector"])}'), ("Monthly budget", f"${budget:g}" if budget else ""),
                ("Port", port or "")) if text) + "</dl>"
            + '<div class="split"><nav class="toc" aria-label="On this page">' + "".join(f'<a href="#{i}">{label}</a>' for i, label in (
                ("people", "People"), ("assistant", "Assistant"), *(() if chat else (("access", "What it may do"),)), ("custom", "Custom settings"),
                ("maintenance", "Maintenance"), ("remove", "Remove"))) + "</nav><div>")
    # people
    rows = "".join(
        f'<tr><th scope="row">{e(v)}</th><td>{kind}</td><td class="act">' + form(
            request, f"/c/{cid}/people/remove", f'<input type="hidden" name="value" value="{e(v)}">'
            f'<button type="submit" class="plain" aria-label="Remove {e(v)}">Remove</button>', inline=True) + "</td></tr>"
        for key, kind in (("allowed_emails", "Person"), ("allowed_domains", "Domain")) for v in auth.get(key, []))
    add = (textarea("people", "Add people (email addresses)", values.get("people", ""), "One per line or separated by commas; a CSV with an 'email' column also works.")
           + '<label for="file">Or upload a CSV file</label><input type="file" id="file" name="file" accept=".csv,.txt,text/csv,text/plain">'
           + ('<label class="check"><input type="checkbox" name="invite" value="1" checked> Also send a Clerk invitation email to each new person</label>'
              if auth["provider"] == "clerk" else "") + '<p><button type="submit">Add these people</button></p>')
    body += ('<section id="people"><h2>People who may sign in</h2><div class="wrap"><table><thead><tr><th scope="col">Who</th><th scope="col">Kind</th>'
             f'<th scope="col" class="act">Remove</th></tr></thead><tbody>{rows}</tbody></table></div>'
             + form(request, f"/c/{cid}/people/add", add, multipart=True)
             + "<h3>Everyone at a company domain</h3>"
             + form(request, f"/c/{cid}/people/domain",
                    field("domain", "Add everyone at this domain", values.get("domain", ""),
                          "A domain such as example.com: anyone with an email address at it may sign in. No @, no *.")
                    + '<p><button type="submit">Add this domain</button></p>')
             + "<p class=\"hint\">The last entry cannot be removed (nobody could sign in). Changes reach the running assistant at once; nobody is signed out.</p></section>")
    # the assistant itself (the same save path for both apps; what is not in the form is never touched)
    tone, contact = values.get("ai_tone", cfg["settings"]["tone"]), values.get("ai_contact", cfg["settings"].get("contact", ""))
    model_form = (field("ai_model", "Model", values.get("ai_model", ai["model"]), "For the gateway: provider/model", extra="required")
                  + field("ai_budget", "Monthly budget in US dollars", values.get("ai_budget", f"{budget:g}" if budget is not None else ""),
                          "Required (above 0) for the gateway; recorded only for other connectors.", kind="number", extra='min="0" step="any"')
                  + textarea("ai_tone", "Tone: how the assistant should sound", tone, "1 to 500 characters.", 3)
                  + field("ai_contact", "Contact for staff who are refused or need help", contact, "e.g. help@youragency.com (optional, up to 120 characters)")
                  + (textarea("ai_starters", "Starter questions on the start screen", values.get("ai_starters", "\n".join(cfg["settings"].get("starters", []))),
                              STARTERS_HINT, 4) if chat else "")
                  + '<p><button type="submit">Save</button></p>')
    body += '<section id="assistant"><h2>Assistant</h2>' + form(request, f"/c/{cid}/ai", model_form) + "</section>"
    parts = (access_section(request, cid, cfg) if not chat else "") + custom_section(request, cid, cfg, values)
    body += parts or ("<section><h2>Features and custom settings</h2><p>Not available yet.</p></section>" if not chat else "")
    # backups and maintenance
    last = factory.list_backups(root, cid)
    backup_info = (f'<p>Last backup: {e(factory.age_text(last[0][3]))} ago. <a href="/backups">All backups</a></p>' if last
                   else '<p>Last backup: never. <a href="/backups">Backups</a></p>')
    maint = [("backup", "Back up now"), ("check", "Check the public address"), *([("gatewaykey", "Apply the budget to the gateway")] if gateway else []), ("stop", "Stop")]
    buttons = "".join(form(request, f"/c/{cid}/do/{a}", f'<button type="submit" class="plain">{label}</button>', inline=True) for a, label in maint)
    body += (f'<section id="maintenance"><h2>Backups and maintenance</h2>{backup_info}<p class="hint">Restart and back up can take a few minutes. Restart signs everyone out.</p><div class="row">{buttons}</div></section>'
             '<section class="danger" id="remove"><h2>Remove this company</h2>' + remove_form(request, cid) + "</section></div></div>")
    return page(request, cfg["name"], body, status)


def remove_form(request, cid):
    inner = (f'<p>This deletes the company\'s containers, its chats and its settings. Back it up first. It cannot be undone.</p>'
             + field("confirm", f"Type {cid} to confirm", "", extra='autocomplete="off" required')
             + '<p><button type="submit" class="danger">Remove this company</button></p>')
    return form(request, f"/c/{cid}/do/remove", inner)


async def company_get(request):
    cid = known(request)
    return await asyncio.to_thread(company_view, request, cid, None, request.query.get("msg", ""))


async def do_action(request):
    cid, action, root = known(request), request.match_info["action"], request.app["root"]
    data = await request.post()
    back = "/backups" if action == "backup" and data.get("back") == "/backups" else f"/c/{cid}"

    def run_start():
        factory.generate(root, cid)
        print(f"{cid} listening on the docker host at 127.0.0.1:{factory.start(root, cid)}")

    def run_restart():
        factory.generate(root, cid)
        factory.restart(root, cid)

    def run_stop():
        print(f"{cid} {'stopped' if factory.stop(root, cid) else 'was not running'}")

    def run_backup():
        final = factory.backup(root, cid)
        print(f"backup: {final} ({final.stat().st_size} bytes)\nThese files hold the company's chats: keep them private.")

    jobs = {"start": run_start, "restart": run_restart, "stop": run_stop, "backup": run_backup,
            "check": lambda: factory.check(root, cid), "welcome": lambda: factory.welcome(root, cid),
            "gatewaykey": lambda: factory.gateway_key(root, cid, False)}
    if action == "remove":
        if str(data.get("confirm", "")).strip() != cid:
            audit(root, "remove-client", cid, "refused", "the id was not typed correctly")
            return await asyncio.to_thread(company_view, request, cid, [f"To remove it, type its id ({cid}) exactly."], "", None, 422)
        fn, title = (lambda: factory.remove_client(root, cid, confirm=cid)), f"Removing {cid}"
        back = "/"
    elif action in jobs:
        fn, title = jobs[action], {"start": "Starting", "restart": "Restarting", "stop": "Stopping", "backup": "Backing up", "check": "Checking",
                                   "welcome": "Welcome note for", "gatewaykey": "Applying the budget to the gateway for"}[action] + f" {cid}"
    else:
        raise web.HTTPNotFound()
    command = {"remove": "remove-client", "check": "check", "welcome": "welcome", "gatewaykey": "gateway-key"}.get(action, action)
    try:
        job = start_job(title, fn, back, action, (root, command, cid, ""))
    except Busy:
        return busy_page(request)
    return await go(job)


async def people_add(request):
    cid, root = known(request), request.app["root"]
    data = await request.post()
    upload, text = data.get("file"), str(data.get("people", ""))
    if getattr(upload, "file", None) and getattr(upload, "filename", ""):
        raw = upload.file.read(1_000_001)
        if len(raw) > 1_000_000:  # never a silent cut: a list that long is not an allow-list
            audit(root, "allow-add", cid, "refused", "the uploaded file is over 1,000,000 bytes")
            return await asyncio.to_thread(company_view, request, cid, ["That file is larger than 1,000,000 bytes. Split it into smaller lists and upload them one at a time."], "", None, 422)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            audit(root, "allow-add", cid, "refused", "the uploaded file is not UTF-8 text")
            return await asyncio.to_thread(company_view, request, cid, ["That file is not UTF-8 text. Save it as CSV (UTF-8) and try again."], "", None, 422)
    emails, problems = invites.parse_people(text)
    if not emails and not problems:
        problems = ["No email addresses were found."]
    if problems:
        audit(root, "allow-add", cid, "refused", f"{len(problems)} problem line(s) in the list")
        return await asyncio.to_thread(company_view, request, cid, problems[:50], "", {"people": text}, 422)
    send = bool(data.get("invite"))

    def run():
        cfg = factory.load(root, cid)
        have = set(cfg["auth"].get("allowed_emails", []))
        new = [x for x in emails if x not in have]
        if len(new) < len(emails):
            print(f"already allowed, skipped: {', '.join(x for x in emails if x in have)}")
        if not new:
            print("Nobody new to add.")
            return 0
        # invite: allow checks the Clerk key before anything is written (a missing or non sk_test_ key refuses, nobody is added) and
        # sends the same invitations as the command line (redirect https://<hostname>/__gate/sign-in)
        return factory.allow(root, cid, "add", new, invite=bool(send and cfg["auth"].get("clerk")))

    try:
        job = start_job(f"Adding people to {cid}", run, f"/c/{cid}", "people", (root, "allow-add", cid, f"{len(emails)} address(es)"))
    except Busy:
        return busy_page(request)
    return await go(job)


async def people_remove(request):
    cid, root = known(request), request.app["root"]
    value = str((await request.post()).get("value", "")).strip()
    try:
        auth = (await asyncio.to_thread(factory.load, root, cid))["auth"]
    except factory.Refused:
        auth = {}
    if value.lower() not in [*auth.get("allowed_emails", []), *auth.get("allowed_domains", [])]:  # the audit never holds an unchecked value
        audit(root, "allow-remove", cid, "refused", "removed 0 entries: not on the list")
        return await asyncio.to_thread(company_view, request, cid, [f"'{value[:60]}' is not on the list; nothing was removed."], "", None, 422)
    try:
        job = start_job(f"Removing {value[:100]} from {cid}", lambda: factory.allow(root, cid, "remove", [value]), f"/c/{cid}", "people",
                        (root, "allow-remove", cid, value.lower()))
    except Busy:
        return busy_page(request)
    return await go(job)


async def people_domain(request):
    cid, root = known(request), request.app["root"]
    domain = str((await request.post()).get("domain", "")).strip().lower()
    if "@" in domain or not re.search(factory.AUTH["properties"]["allowed_domains"]["items"]["pattern"], domain) or len(domain) > 100:
        audit(root, "allow-add-domain", cid, "refused", "not a valid domain")
        return await asyncio.to_thread(company_view, request, cid, [f"'{domain[:60]}' is not a domain. Write it like example.com (no @, no *, no /)."],
                                       "", {"domain": domain[:100]}, 422)
    try:
        job = start_job(f"Adding everyone at {domain} to {cid}", lambda: factory.allow(root, cid, "add", [domain]), f"/c/{cid}", "people",
                        (root, "allow-add-domain", cid, domain))
    except Busy:
        return busy_page(request)
    return await go(job)


def save_edit(request, cid, edit, values, command="settings"):
    """Load, let edit(cfg) change it (returns problems), validate, save. Returns a response."""
    root = request.app["root"]
    try:
        with exclusive():  # the company lock spans load to save, so a CLI change in between is refused (busy), never overwritten
            problems = factory.edit_client(root, cid, edit, command)
    except Busy:
        audit(root, command, cid, "refused", "another action was still running")
        return busy_page(request)
    except factory.Refused as error:
        problems = str(error).splitlines()
    if problems:
        audit(root, command, cid, "refused", problems[0][:100])
        return company_view(request, cid, problems, "", values, 422)
    audit(root, command, cid, "ok", "saved")
    raise web.HTTPSeeOther(f"/c/{cid}?msg=saved")


async def ai_post(request):
    cid = known(request)
    data = await request.post()
    get = lambda k: str(data.get(k, "")).strip()
    model, budget = get("ai_model"), get("ai_budget")
    values = {"ai_model": model, "ai_budget": budget, **{k: str(data[k]).strip() for k in ("ai_tone", "ai_contact", "ai_starters") if k in data}}

    def edit(cfg):
        cfg["ai"]["model"] = model
        if budget:
            try:
                cfg["ai"]["monthly_budget"] = float(budget)
            except ValueError:
                return ["The monthly budget must be a number."]
            if not math.isfinite(cfg["ai"]["monthly_budget"]):
                return ["The monthly budget must be a finite number (not inf or nan)."]
        else:
            cfg["ai"].pop("monthly_budget", None)
        problems, settings = [], cfg["settings"]
        if "ai_tone" in values:  # only what the form sent is changed
            if not 1 <= len(values["ai_tone"]) <= 500:
                problems.append("The tone must be 1 to 500 characters (now %d)." % len(values["ai_tone"]))
            settings["tone"] = values["ai_tone"]
        if "ai_contact" in values:
            if len(values["ai_contact"]) > 120:
                problems.append("The contact must be 120 characters or fewer (now %d)." % len(values["ai_contact"]))
            settings.pop("contact", None) if not values["ai_contact"] else settings.update(contact=values["ai_contact"])
        if "ai_starters" in values and factory.app_of(cfg) == "librechat":  # Hermes has none: a forged field is ignored
            lines = [x.strip() for x in values["ai_starters"].splitlines() if x.strip()]
            if len(lines) > 4:
                problems.append("Use at most 4 starter questions (one per line).")
            if any(len(x) > 120 for x in lines):
                problems.append("Each starter question must be 120 characters or fewer.")
            if len(set(lines)) < len(lines):
                problems.append("Each starter question must be different.")
            if any(re.search(r"[\x00-\x1f\x7f]", x) for x in lines):
                problems.append("Starter questions cannot contain tabs or other control characters.")
            settings.pop("starters", None) if not lines else settings.update(starters=lines)
        return problems

    return await asyncio.to_thread(save_edit, request, cid, edit, values, "ai-settings")


async def settings_post(request):
    """Two forms post here: group=access (Hermes: features and lock-down) and group=custom. A group changes only its own keys."""
    cid = known(request)
    data = await request.post()
    props, group = factory.SCHEMA["properties"], data.get("group", "")
    values = {"custom_company": str(data.get("custom_company", "")), "custom_people": str(data.get("custom_people", ""))}

    def edit(cfg):
        problems = []
        if group == "access":
            if factory.app_of(cfg) == "librechat":
                return ["A chat assistant has no features or lock-down to change (its lock-down is always on). Nothing was saved."]
            if "lockdown" in props["settings"].get("properties", {}):
                choice = data.get("lockdown", "")
                cfg["settings"].pop("lockdown", None) if not choice else cfg["settings"].update(lockdown=choice == "on")
            if "features" in props:
                features = dict(cfg.get("features") or {})
                for name in tuple(props["features"].get("properties") or FEATURE_NAMES):
                    choice = data.get(f"feat_{name}", "")
                    features.pop(name, None) if not choice else features.update({name: choice == "on"})
                cfg.pop("features", None)
                if features:
                    cfg["features"] = features
        elif group == "custom" and "custom" in props:
            company, bad1 = parse_pairs(values["custom_company"], False)
            people, bad2 = parse_pairs(values["custom_people"], True)
            problems += [f"company settings, {p}" for p in bad1] + [f"people settings, {p}" for p in bad2]
            cfg.pop("custom", None)
            custom = {k: v for k, v in (("company", company), ("people", people)) if v}
            if custom:
                cfg["custom"] = custom
        else:
            problems.append("Nothing to save: this form is out of date. Reload the page and try again.")
        return problems

    return await asyncio.to_thread(save_edit, request, cid, edit, values, "settings")


# ---------- backups ----------
def size_text(n):
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{max(n // 1000, 1 if n else 0)} KB"


def backups_view(request, errors=None, status=200):
    root = request.app["root"]
    found = factory.list_backups(root)  # newest first
    ids = sorted(p.parent.name for p in root.glob("clients/*/client.yml"))
    newest = {}
    for _, cid, _, created in found:
        newest.setdefault(cid, created)
    body = "<h1>Backups</h1>" + alert(errors)
    body += ('<p class="hint">A backup holds the company\'s chats: keep these files private. Backing up takes a few minutes and pauses the company\'s '
             "assistant for a moment.</p>")
    if ids:
        rows = "".join(
            f'<tr><th scope="row">{e(c)}</th><td>{e(factory.age_text(newest[c]) + " ago") if c in newest else "never"}</td><td class="act">'
            + form(request, f"/c/{c}/do/backup", f'<input type="hidden" name="back" value="/backups"><button type="submit" class="plain" '
                   f'aria-label="Back up {e(c)} now">Back up now</button>', inline=True) + "</td></tr>" for c in ids)
        body += ('<section><h2>Back up</h2><div class="wrap"><table><thead><tr><th scope="col">Company</th><th scope="col">Last backup</th>'
                 f'<th scope="col" class="act">Back up now</th></tr></thead><tbody>{rows}</tbody></table></div>'
                 + form(request, "/backups/all",
                        field("keep", "Keep only the newest N backups of each company (optional)", "", "Leave empty to keep everything. Older backups of each "
                              "company beyond N are deleted; the one just made is never deleted. A whole number, 1 or more.", kind="number",
                              extra='min="1" step="1"') + '<p><button type="submit">Back up all companies</button></p>') + "</section>")
    else:
        body += "<p>No companies yet, so nothing to back up.</p>"
    if found:
        trs = "".join(f'<tr><th scope="row">{e(cid)}</th><td>{e(path.name)}</td><td>{e(size_text(size))}</td><td>{e(factory.age_text(created))} ago</td></tr>'
                      for path, cid, size, created in found)
        body += ('<h2>All backups, newest first</h2><div class="wrap"><table><thead><tr><th scope="col">Company</th><th scope="col">File name</th>'
                 f'<th scope="col">Size</th><th scope="col">Age</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        body += '<div role="status" class="msg note">No backups yet.</div>'
    return page(request, "Backups", body, status)


async def backups_get(request):
    return await asyncio.to_thread(backups_view, request)


async def backups_all(request):
    root = request.app["root"]
    text = str((await request.post()).get("keep", "")).strip()
    keep = None
    if text:
        if not re.fullmatch(r"[0-9]{1,6}", text) or int(text) < 1:
            audit(root, "backup-all", None, "refused", "keep must be a whole number, 1 or more")
            return await asyncio.to_thread(backups_view, request, ["'Keep the newest' must be a whole number, 1 or more (or leave it empty)."], 422)
        keep = int(text)

    def run():
        results = factory.backup_all(root, keep)
        return 1 if any(r[2] for r in results) else 0

    try:
        job = start_job("Backing up all companies", run, "/backups", "backup-all",
                        (root, "backup-all", None, f"keep newest {keep}" if keep else "keep everything"))
    except Busy:
        return busy_page(request)
    return await go(job)


# ---------- health ----------
def health_view(request):
    root = request.app["root"]
    try:
        rows = factory.health_report(root)
    except factory.Refused as error:
        return page(request, "Health", "<h1>Health</h1>" + alert(["The health report could not be made:", *str(error).splitlines()[:5]]), 503)
    bad = [r for r in rows if r["problems"]]
    body = "<h1>Health</h1>"
    if not rows:
        body += '<div role="status" class="msg note">No companies yet.</div>'
    elif bad:
        items = "".join(f"<li>{e(r['id'])}: {e('; '.join(r['problems']))}</li>" for r in bad)
        body += (f'<div role="alert" class="msg err"><strong>{len(bad)} of {len(rows)} companies need attention.</strong><ul>{items}</ul></div>')
    else:
        body += status_box(f"All {len(rows)} companies are healthy.")
    if rows:
        trs = ""
        for r in rows:
            spend = f"${r['spend']:.2f} / ${r['budget']:g}" + (f" ({r['percent']:g}%)" if r["percent"] is not None else "") if r["spend"] is not None else (
                f"? / ${r['budget']:g}" if r["budget"] else "-")
            backup_text = f"{r['backup_days']} days ago" if r["backup_days"] is not None else "never"
            problems = ("<strong>Problem:</strong> " + e("; ".join(r["problems"]))) if r["problems"] else "None"
            trs += (f'<tr{" class=\"problem\"" if r["problems"] else ""}><th scope="row">{e(r["id"])}</th><td>{state_pill(r["state"])}</td><td>{e(spend)}</td>'
                    f'<td>{e(backup_text)}</td><td>{e({True: "On", False: "Off", None: "-"}[r["lockdown"]])}</td><td>{problems}</td></tr>')
        body += ('<div class="wrap"><table><thead><tr>' + "".join(f'<th scope="col">{h}</th>' for h in (
            "Company", "State", "Spend / budget", "Last backup", "Lock-down", "Problems")) + f"</tr></thead><tbody>{trs}</tbody></table></div>")
    return page(request, "Health", body)


async def health_get(request):
    return await asyncio.to_thread(health_view, request)


# ---------- audit log ----------
async def audit_get(request):
    root = request.app["root"]
    company, tail_text, errors = request.query.get("company", ""), request.query.get("tail", "50"), []
    if company and not re.fullmatch(factory.CLIENT_ID, company):
        errors.append("Choose a company from the list.")
        company = ""
    if tail_text not in ("50", "200"):
        errors.append("Choose 50 or 200 entries.")
        tail_text = "50"
    entries = list(reversed(await asyncio.to_thread(factory.read_audit, root, company or None, int(tail_text))))
    ids = sorted({*(p.parent.name for p in root.glob("clients/*/client.yml")), *([company] if company else [])})
    controls = (select("company", "Show the log of", [("", "All companies")] + [(c, c) for c in ids], company)
                + select("tail", "How many entries", [("50", "The last 50"), ("200", "The last 200")], tail_text)
                + '<p><button type="submit">Show</button></p>')
    body = ("<h1>Audit log</h1><p class=\"hint\">Everything changed from this page or the command line, newest first. Secrets are never recorded.</p>"
            + alert(errors).replace("Nothing was changed.", "") + f'<form method="get" action="/audit">{controls}</form>')
    if entries:
        trs = "".join(f'<tr><th scope="row">{e(str(x.get("time") or "-"))}</th><td>{e(str(x.get("who") or "-"))}</td><td>{e(str(x.get("command") or "-"))}</td>'
                      f'<td>{e(str(x.get("client") or "-"))}</td><td>{e(str(x.get("outcome") or "-"))}</td><td>{e(str(x.get("summary") or ""))}</td></tr>'
                      for x in entries)
        body += ('<div class="wrap"><table><thead><tr>' + "".join(f'<th scope="col">{h}</th>' for h in ("Time (UTC)", "Who", "What", "Company", "Result", "Note"))
                 + f"</tr></thead><tbody>{trs}</tbody></table></div>")
    else:
        body += '<div role="status" class="msg note">No entries.</div>'
    return page(request, "Audit log", body, 422 if errors else 200)


# ---------- gateway ----------
def gateway_view(request, errors=None):
    root = request.app["root"]
    try:
        have = set(factory.gateway_keys(root))
        problem = []
    except factory.Refused as error:
        have, problem = set(), [first_line(error)]
    try:
        state = factory.container_states(factory.GATEWAY).get(factory.GATEWAY)
        running = "Not created yet" if state is None else state.capitalize()
    except factory.Refused as error:
        running = "Unknown (" + first_line(error) + ")"
    rows = "".join(f'<tr class="{'have' if p in have else 'off'}"><th scope="row">{e(p)}</th><td>{e("GATEWAY_" + p.upper() + "_KEY")}</td><td>{"present" if p in have else "missing"}</td></tr>'
                   for p in factory.GATEWAY_PROVIDERS)
    body = ("<h1>AI gateway</h1>" + alert(problem + (errors or []))
            + f"<section><h2>Status</h2><p>The shared gateway: <strong>{e(running)}</strong></p><div class=\"row\">"
            + form(request, "/gateway/status", '<button type="submit" class="plain">Check the gateway now</button>', inline=True)
            + form(request, "/gateway/up", '<button type="submit">Start or update the gateway</button>', inline=True)
            + '</div><p class="hint">Starting or updating applies the keys below and takes up to two minutes.</p></section>'
            + "<section><h2>Provider keys in .env</h2><p class=\"hint\">Only the names are shown, never the keys. To add one, put "
              "the line NAME=key in the .env file on this PC, then press Start or update.</p>"
            + f'<div class="wrap"><table><thead><tr><th scope="col">Provider</th><th scope="col">Setting name</th><th scope="col">State</th></tr></thead>'
              f"<tbody>{rows}</tbody></table></div></section>")
    return page(request, "AI gateway", body)


async def gateway_get(request):
    return await asyncio.to_thread(gateway_view, request)


async def gateway_do(request):
    root, action = request.app["root"], request.match_info["action"]
    if action not in ("up", "status"):
        raise web.HTTPNotFound()
    fn = (lambda: factory.gateway_up(root)) if action == "up" else (lambda: factory.gateway_status(root))
    try:
        job = start_job("Starting the gateway" if action == "up" else "Gateway status", fn, "/gateway", "gateway",
                        (root, "gateway-up" if action == "up" else "gateway-status", None, ""))
    except Busy:
        return busy_page(request)
    return await go(job)


# ---------- web addresses (Cloudflare Tunnel) ----------
def addresses_view(request):
    root = request.app["root"]
    tunnel, problem = tunnel_info(root)
    body = "<h1>Web addresses</h1>" + alert(["Could not check the web address connection:", problem] if problem else []).replace(
        "This did not work. Nothing was changed.", "Some information is missing.")
    if tunnel and not tunnel["cert"]:
        body += ("<p>Here you connect each company's web address to the internet. It runs through your Cloudflare account, and nothing on this PC is opened to the internet. "
                 "First Cloudflare must allow this PC to add web addresses to your domain. You do this once.</p>"
                 '<ol class="steps"><li>Open a terminal window on this PC (PowerShell).</li>'
                 f"<li>Copy this line into it and press Enter. It prints a link: open the link, sign in to Cloudflare, choose your domain and press Authorize.<pre>{e(factory.tunnel_login(root))}</pre></li>"
                 '<li>When the page says Success, come back here. <a class="button plain" href="/addresses">Check again</a></li></ol>'
                 '<p class="hint">Why: the line saves a permission file in this PC\'s data folder. This page never shows it. Without it, no web address can be added.</p>')
        return page(request, "Web addresses", body)
    rows = ""
    for path in sorted(root.glob("clients/*/client.yml")):
        try:
            cfg = factory.load(root, path.parent.name)
        except factory.Refused:
            rows += f'<tr><th scope="row">{e(path.parent.name)}</th><td>-</td><td>{pill("Invalid settings", "err")}</td></tr>'
            continue
        rows += f'<tr><th scope="row">{e(cfg["name"])}</th><td>{e(cfg["hostname"])}</td><td>{address_pill(cfg, tunnel)}</td></tr>'
    if tunnel:
        body += (f'<p>The connection to Cloudflare is <strong>{"running" if tunnel["running"] else "not running" if tunnel["created"] else "not created yet"}</strong>. '
                 "Existing DNS records in Cloudflare are never changed: a name that already has one is left alone and reported.</p>"
                 + form(request, "/addresses/up", '<button type="submit">Connect all web addresses</button>', inline=True)
                 + '<p class="hint">This adds a Cloudflare address for every company that has none yet, and takes a minute or two. Companies with a test login or a test address stay private.</p>')
    body += ('<div class="wrap"><table><thead><tr><th scope="col">Company</th><th scope="col">Web address</th><th scope="col">State</th></tr></thead>'
             f"<tbody>{rows}</tbody></table></div>") if rows else '<div role="status" class="msg note">No companies yet.</div>'
    return page(request, "Web addresses", body)


async def addresses_get(request):
    return await asyncio.to_thread(addresses_view, request)


async def addresses_up(request):
    root = request.app["root"]
    try:
        job = start_job("Connecting web addresses", lambda: factory.tunnel_up(root), "/addresses", "tunnel", (root, "tunnel-up", None, ""))
    except Busy:
        return busy_page(request)
    return await go(job)


# ---------- app ----------
def make_app(root, token):
    app = web.Application(middlewares=[guard], client_max_size=1024 ** 2 + 4096)
    app["root"], app["token"], app["sessions"] = Path(root), token, {}
    app.add_routes([
        web.get("/", home), web.get("/new", new_get), web.post("/new", new_post), web.get("/gateway", gateway_get),
        web.get("/backups", backups_get), web.post("/backups/all", backups_all), web.get("/health", health_get), web.get("/audit", audit_get),
        web.get("/addresses", addresses_get), web.post("/addresses/up", addresses_up),
        web.post("/c/{id}/people/domain", people_domain),
        web.post("/gateway/{action}", gateway_do), web.get("/job/{jid}", job_page), web.get("/job/{jid}/state", job_state), web.get("/app.js", app_js), web.get("/c/{id}", company_get),
        web.post("/c/{id}/people/add", people_add), web.post("/c/{id}/people/remove", people_remove),
        web.post("/c/{id}/ai", ai_post), web.post("/c/{id}/settings", settings_post), web.post("/c/{id}/do/{action}", do_action)])
    return app


def serve(host=HOST, port=PORT, root=factory.ROOT):
    if (host, port) != (HOST, PORT):  # never any other address: this page can start, stop and remove companies
        raise SystemExit(f"refused: admin.py only listens on {NETLOC}")
    token = secrets.token_urlsafe(32)
    print(f"Open this address in your browser (it works once):\n  {ORIGIN}/?t={token}\nStop with Ctrl+C.")
    web.run_app(make_app(root, token), host=host, port=port, print=None)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        raise SystemExit("refused: admin.py takes no options; it only listens on " + NETLOC)
    serve()
