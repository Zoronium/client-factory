# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#   "aiohttp==3.14.5",
#   "PyJWT==2.15.1",
#   "cryptography==50.0.2",
#   "clerk-backend-api==7.2.0",
# ]
# ///
"""Load test of gate/gate.py (PLAN_NIGHT item 11). Local, no VM, no docker. Run: uv run spike/load_gate.py [--dur 4]

Three processes, so the gate's memory and CPU are its own and the load generator does not steal its event loop:
  gate   : gate.build_app(...) with dev auth (FACTORY_ALLOW_DEV_AUTH=1), a model relay and an egress proxy, run by
           web.run_app exactly as gate.main() does (this script, "--gate cfg.json")
  fakes  : fake Hermes (JSON, 1 MB, SSE, websocket echo, 50 MB firehose), fake model (SSE), TCP echo (this script, "--fakes")
  client : this script; for each scenario it measures "direct to the fake" and "through the gate" with the same code.
"Added latency" = gate minus direct, per percentile. Results are printed and written to data/load_gate.md.
Nothing in gate/ is modified; the gate module is only imported for its constants and for the allow-file micro-benchmark.
The "before" numbers in data/load_gate.md come from the gate as it was before the three fixes (kept by hand); this script writes the "after".
"""
import argparse
import asyncio
import ctypes
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import aiohttp
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gate"))

HOST = "client-a.example.com"
USER = "owner@example.com"
HERMES = "hermes-token-7f3a9c41"
MODEL_TOKEN = "model-token-abc"
MODEL_KEY = "sk-real-model-key-xyz"
GATE_HDR = {"Host": HOST, "X-Factory-Dev-User": USER}
SSE_CHUNKS, SSE_SECONDS = 50, 1.0
MODEL_CHUNKS, MODEL_SECONDS = 20, 0.5
FIREHOSE_BYTES = 50 * 1024 * 1024


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ================================================================== fakes process

async def run_fakes(ports):
    stats = {"fast50_sent": 0, "fast50_active": 0, "ws_open": 0, "ws_peak": 0, "requests": 0}
    big = os.urandom(1024 * 1024)
    small = json.dumps({"status": "ok", "version": "0.0-fake", "gateway_running": True, "active_sessions": 3}).encode()

    async def status(request):
        stats["requests"] += 1
        return web.Response(body=small, content_type="application/json")

    async def download(request):
        stats["requests"] += 1
        return web.Response(body=big, content_type="application/octet-stream")

    async def sse(request):
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"})
        await resp.prepare(request)
        for i in range(SSE_CHUNKS):
            await resp.write(f"data: {json.dumps({'i': i, 'delta': 'token '})}\n\n".encode())
            await asyncio.sleep(SSE_SECONDS / SSE_CHUNKS)
        await resp.write_eof()
        return resp

    async def ws_echo(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        stats["ws_open"] += 1
        stats["ws_peak"] = max(stats["ws_peak"], stats["ws_open"])
        try:
            async for m in ws:
                if m.type == aiohttp.WSMsgType.TEXT:
                    await ws.send_str(m.data)
                elif m.type == aiohttp.WSMsgType.BINARY:
                    await ws.send_bytes(m.data)
        finally:
            stats["ws_open"] -= 1
        return ws

    async def fast50(request):
        resp = web.StreamResponse(headers={"Content-Type": "application/octet-stream"})
        await resp.prepare(request)
        stats["fast50_active"] += 1
        chunk = b"x" * 65536
        try:
            for _ in range(FIREHOSE_BYTES // len(chunk)):
                await resp.write(chunk)  # awaits drain: this is how much the next hop really accepted
                stats["fast50_sent"] += len(chunk)
            await resp.write_eof()
        finally:
            stats["fast50_active"] -= 1
        return resp

    async def get_stats(request):
        out = dict(stats)
        if request.query.get("reset"):
            stats["fast50_sent"] = 0
            stats["ws_peak"] = stats["ws_open"]
        return web.json_response(out)

    async def model(request):
        await request.read()
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        for i in range(MODEL_CHUNKS):
            await resp.write(f"data: {json.dumps({'choices': [{'delta': {'content': 'tok'}}]})}\n\n".encode())
            await asyncio.sleep(MODEL_SECONDS / MODEL_CHUNKS)
        await resp.write(b"data: [DONE]\n\n")
        await resp.write_eof()
        return resp

    async def echo(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    hermes = web.Application()
    hermes.router.add_get("/api/status", status)
    hermes.router.add_get("/big", download)
    hermes.router.add_get("/sse", sse)
    hermes.router.add_get("/ws", ws_echo)
    hermes.router.add_get("/fast50", fast50)
    hermes.router.add_get("/__stats", get_stats)
    mdl = web.Application()
    mdl.router.add_post("/v1/chat/completions", model)
    for app, port in ((hermes, ports["hermes"]), (mdl, ports["model"])):
        r = web.AppRunner(app, access_log=None)
        await r.setup()
        await web.TCPSite(r, "127.0.0.1", port, backlog=2048).start()
    await asyncio.start_server(echo, "127.0.0.1", ports["echo"], backlog=2048)
    print("ready", flush=True)
    await asyncio.Event().wait()


# ================================================================== gate process

def run_gate(cfg_path):
    import gate
    cfg = json.loads(Path(cfg_path).read_text())
    env = {**os.environ, "GATE_HERMES_TOKEN": HERMES, "FACTORY_ALLOW_DEV_AUTH": "1", "GATE_MODEL_TOKEN": MODEL_TOKEN,
           "MODEL_KEY": MODEL_KEY}
    app = gate.build_app(cfg, env)
    Path(cfg_path + ".pid").write_text(str(os.getpid()))  # the venv python.exe on Windows is a launcher: its child is the real process
    web.run_app(app, host="127.0.0.1", port=cfg["listen_port"], print=None, access_log=None, backlog=2048)


# ================================================================== process helpers (Windows first, /proc fallback)

class _PMC(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong), ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t), ("PrivateUsage", ctypes.c_size_t)]


def proc_info(pid):
    """(working-set MB, private MB, open handles/fds) of a process, or (nan, nan, -1)."""
    if os.name == "nt":
        k32, psapi = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("psapi", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PMC), ctypes.c_ulong]
        k32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(0x0410, 0, pid)  # QUERY_INFORMATION | VM_READ
        if not h:
            return float("nan"), float("nan"), -1
        try:
            c, n = _PMC(), ctypes.c_ulong()
            c.cb = ctypes.sizeof(c)
            psapi.GetProcessMemoryInfo(h, ctypes.byref(c), c.cb)
            k32.GetProcessHandleCount(h, ctypes.byref(n))
            return c.WorkingSetSize / 2**20, c.PrivateUsage / 2**20, n.value
        finally:
            k32.CloseHandle(h)
    try:
        rss = int([l for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS")][0].split()[1]) / 1024
        return rss, rss, len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return float("nan"), float("nan"), -1


def cpu_seconds(pid):
    if os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        k32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
        h = k32.OpenProcess(0x1000, 0, pid)
        if not h:
            return float("nan")
        a, b, kt, ut = (ctypes.c_ulonglong() for _ in range(4))
        k32.GetProcessTimes(h, a, b, kt, ut)
        k32.CloseHandle(h)
        return (kt.value + ut.value) / 1e7
    return float("nan")


class Sampler:
    """Polls a pid every 0.25 s; keeps the peak working set and peak handle count."""

    def __init__(self, pid):
        self.pid, self.peak_ws, self.peak_priv, self.peak_h, self.task = pid, 0.0, 0.0, 0, None

    async def _run(self):
        while True:
            ws, pr, h = proc_info(self.pid)
            self.peak_ws, self.peak_priv, self.peak_h = max(self.peak_ws, ws), max(self.peak_priv, pr), max(self.peak_h, h)
            await asyncio.sleep(0.25)

    def start(self):
        self.task = asyncio.create_task(self._run())
        return self

    async def stop(self):
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        return self


# ================================================================== environment

def kill(pr):
    for pid in (getattr(pr, "real_pid", None),):
        if pid:
            try:
                os.kill(pid, 15)
            except OSError:
                pass
    if pr.poll() is None:
        pr.terminate()


class Env:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="loadgate-")
        self.procs = []
        self.p = {k: free_port() for k in ("hermes", "model", "echo", "gate", "egress", "model_relay")}

    def spawn(self, args, wait_ready=False, env=None):
        pr = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), *args], env={**os.environ, **(env or {})}, stdout=subprocess.PIPE if wait_ready else subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, text=True)
        self.procs.append(pr)
        if wait_ready:
            assert pr.stdout.readline().strip() == "ready"
        return pr

    def start_fakes(self):
        return self.spawn(["--fakes", json.dumps(self.p)], wait_ready=True)

    def start_gate(self, port_key="gate", egress_key="egress", model_key="model_relay", **extra):
        cfg = {"hostname": HOST, "upstream": f"http://127.0.0.1:{self.p['hermes']}", "provider": "dev",
               "allowed_emails": [USER], "allowed_domains": [],
               "egress_allow": [f"127.0.0.1:{self.p['echo']}"], "listen_host": "127.0.0.1",
               "listen_port": self.p[port_key], "egress_port": self.p[egress_key],
               "model": {"upstream": f"http://127.0.0.1:{self.p['model']}", "key_env": "MODEL_KEY", "header": "authorization",
                         "port": self.p[model_key]}, **extra}
        path = Path(self.tmp.name) / f"gate-{port_key}.json"
        path.write_text(json.dumps(cfg))
        pidfile = Path(str(path) + ".pid")
        pidfile.unlink(missing_ok=True)
        pr = self.spawn(["--gate", str(path)])
        for _ in range(100):
            if pidfile.exists() and pidfile.read_text():
                break
            time.sleep(0.1)
        pr.real_pid = int(pidfile.read_text())
        return pr

    def stop(self):
        for pr in self.procs:
            kill(pr)
        for pr in self.procs:
            if pr.poll() is None:
                kill(pr)
        for pr in self.procs:
            try:
                pr.wait(5)
            except subprocess.TimeoutExpired:
                pr.kill()
        try:
            self.tmp.cleanup()
        except OSError:
            pass


async def wait_port(port, tries=100):
    for _ in range(tries):
        try:
            _, w = await asyncio.open_connection("127.0.0.1", port)
            w.close()
            return
        except OSError:
            await asyncio.sleep(0.1)
    raise RuntimeError(f"port {port} never opened")


# ================================================================== load generation

def pct(xs, q):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q / 100 * len(xs)))]


class Cell:
    def __init__(self):
        self.lat, self.total, self.errs, self.n, self.secs = [], [], {}, 0, 0.0
        self.mem = self.peak_ws = self.peak_h = self.cpu = None

    def err(self, key):
        self.errs[key] = self.errs.get(key, 0) + 1

    def row(self):
        s = {"n": self.n, "rps": self.n / self.secs if self.secs else 0}
        for q in (50, 95, 99):
            s[f"p{q}"] = pct(self.lat, q) * 1000
        s["tot50"] = pct(self.total, 50) * 1000
        s["errs"] = sum(self.errs.values())
        s["errmap"] = dict(self.errs)
        return s


def make_ops(mode, ports):
    """Returns {scenario: async op(session, cell, state)} for direct (fake Hermes/model) or through the gate."""
    if mode == "direct":
        base, hdr = f"http://127.0.0.1:{ports['hermes']}", {"Authorization": f"Bearer {HERMES}"}
        mbase, mhdr = f"http://127.0.0.1:{ports['model']}", {"Authorization": "Bearer x"}
    else:
        base, hdr = f"http://127.0.0.1:{ports['gate']}", dict(GATE_HDR)
        mbase, mhdr = f"http://127.0.0.1:{ports['model_relay']}", {"Authorization": f"Bearer {MODEL_TOKEN}"}
    body = json.dumps({"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi " * 50}]})

    async def http_full(s, cell, path):
        t0 = time.perf_counter()
        async with s.get(base + path, headers=hdr) as r:
            data = await r.read()
            ok = r.status == 200
            status = r.status
        t1 = time.perf_counter()
        if not ok:
            return cell.err(status)
        cell.lat.append(t1 - t0)
        cell.total.append(t1 - t0)
        cell.n += 1
        return data

    async def small(s, cell):
        await http_full(s, cell, "/api/status")

    async def big(s, cell):
        await http_full(s, cell, "/big")

    async def stream(s, cell, method, url, h, data=None):
        t0 = time.perf_counter()
        first = None
        async with s.request(method, url, headers=h, data=data) as r:
            if r.status != 200:
                await r.read()
                return cell.err(r.status)
            async for _ in r.content.iter_any():
                if first is None:
                    first = time.perf_counter()
        t1 = time.perf_counter()
        cell.lat.append((first or t1) - t0)
        cell.total.append(t1 - t0)
        cell.n += 1

    async def sse(s, cell):
        await stream(s, cell, "GET", base + "/sse", hdr)

    async def model(s, cell):
        await stream(s, cell, "POST", mbase + "/v1/chat/completions", {**mhdr, "Content-Type": "application/json"}, body)

    async def ws(s, cell):  # one websocket per worker iteration: connect, 20 round trips, close
        async with s.ws_connect(base.replace("http", "ws") + "/ws", headers=hdr) as w:
            for i in range(20):
                t0 = time.perf_counter()
                await w.send_str("ping-%d" % i)
                m = await w.receive(timeout=10)
                if m.type != aiohttp.WSMsgType.TEXT:
                    return cell.err("ws_" + m.type.name)
                t1 = time.perf_counter()
                cell.lat.append(t1 - t0)
                cell.total.append(t1 - t0)
                cell.n += 1

    return {"small GET": small, "1 MB download": big, "SSE reply (50 chunks/1 s)": sse, "websocket echo RT": ws,
            "model relay SSE": model}


async def run_cell(op, conc, dur, gate_pid=None):
    cell = Cell()
    conn = aiohttp.TCPConnector(limit=0, limit_per_host=0, force_close=False)
    sampler = Sampler(gate_pid).start() if gate_pid else None
    cpu0 = cpu_seconds(gate_pid) if gate_pid else 0
    async with aiohttp.ClientSession(connector=conn, auto_decompress=False,
                                     timeout=aiohttp.ClientTimeout(total=30, sock_connect=10)) as s:
        deadline = time.perf_counter() + dur

        async def worker():
            while time.perf_counter() < deadline:
                try:
                    await op(s, cell)
                except Exception as e:  # noqa: BLE001 - every failure kind is a data point
                    cell.err(type(e).__name__)
                    await asyncio.sleep(0.05)

        t0 = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(conc)))
        cell.secs = time.perf_counter() - t0
    if sampler:
        await sampler.stop()
        cell.peak_ws, cell.peak_h = sampler.peak_ws, sampler.peak_h
        cell.mem = proc_info(gate_pid)[0]
        cell.cpu = (cpu_seconds(gate_pid) - cpu0) / cell.secs * 100  # % of one core
    return cell


# ================================================================== limits

async def raw_connect(port, rcvbuf=None):
    s = socket.socket()
    s.setblocking(False)
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    await asyncio.get_running_loop().sock_connect(s, ("127.0.0.1", port))
    return await asyncio.open_connection(sock=s)


async def fetch_stats(env, reset=False):
    async with aiohttp.ClientSession() as s:
        async with s.get(f"http://127.0.0.1:{env.p['hermes']}/__stats" + ("?reset=1" if reset else "")) as r:
            return await r.json()


async def limit_egress(env, gate_pid, out):
    import gate as gate_mod
    cap, port, echo = gate_mod.EGRESS_MAX, env.p["egress"], env.p["echo"]
    res = {"cap": cap}
    # (a) 2x the cap of well-formed CONNECTs, all held open
    conns, t0 = [], time.perf_counter()

    async def one():
        t = time.perf_counter()
        r, w = await raw_connect(port)
        w.write(f"CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 20)
        conns.append(w)
        return head.split(b" ")[1].decode(), time.perf_counter() - t

    got = await asyncio.gather(*(one() for _ in range(cap * 2)), return_exceptions=True)
    codes = {}
    for g in got:
        k = g[0] if isinstance(g, tuple) else type(g).__name__
        codes[k] = codes.get(k, 0) + 1
    res["at_2x"] = codes
    refused_lat = [g[1] for g in got if isinstance(g, tuple) and g[0] == "503"]
    res["refusal_ms_p50"] = pct(refused_lat, 50) * 1000
    res["gate_h_while_open"] = proc_info(gate_pid)[2]
    for w in conns:
        w.close()
    await asyncio.sleep(1.0)
    r, w = await raw_connect(port)  # slots released?
    w.write(f"CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    res["after_close"] = (await r.readuntil(b"\r\n\r\n")).split(b" ")[1].decode()
    w.close()
    await asyncio.sleep(0.5)
    # (b) cap slots taken by connections that never send a request line (no credential is needed to reach :3128)
    silent = [(await raw_connect(port))[1] for _ in range(cap)]
    await asyncio.sleep(0.3)
    r, w = await raw_connect(port)
    w.write(f"CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    res["legit_while_silent_flood"] = (await r.readuntil(b"\r\n\r\n")).split(b" ")[1].decode()
    w.close()
    t0, recovered = time.perf_counter(), (0.0 if res["legit_while_silent_flood"] == "200" else None)
    while recovered is None and time.perf_counter() - t0 < 25:  # the head timeout should free them
        await asyncio.sleep(1)
        r, w = await raw_connect(port)
        w.write(f"CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        code = (await r.readuntil(b"\r\n\r\n")).split(b" ")[1].decode()
        w.close()
        if code == "200":
            recovered = time.perf_counter() - t0
            break
    res["silent_flood_recovered_after_s"] = recovered
    for w in silent:
        w.close()
    out["egress"] = res


async def limit_ws(env, gate_pid, out, n=1000):
    before = proc_info(gate_pid)
    h0 = before[2]
    await fetch_stats(env, reset=True)
    sem, socks, fails = asyncio.Semaphore(250), [], {}
    t0 = time.perf_counter()
    conn = aiohttp.TCPConnector(limit=0)
    async with aiohttp.ClientSession(connector=conn, timeout=aiohttp.ClientTimeout(total=6)) as s:
        async def open_one():
            async with sem:
                try:
                    socks.append(await s.ws_connect(f"ws://127.0.0.1:{env.p['gate']}/ws", headers=GATE_HDR))
                except Exception as e:  # noqa: BLE001
                    fails[type(e).__name__] = fails.get(type(e).__name__, 0) + 1

        await asyncio.gather(*(open_one() for _ in range(n)))
        t_open = time.perf_counter() - t0
        await asyncio.sleep(2)
        mid = proc_info(gate_pid)
        st = await fetch_stats(env)
        # still alive? echo on 50 random ones
        ok = 0
        for w in socks[:: max(1, len(socks) // 50)]:
            await w.send_str("x")
            m = await w.receive(timeout=5)
            ok += m.type == aiohttp.WSMsgType.TEXT
        for w in socks:
            await w.close()
        await asyncio.sleep(2)
        after = proc_info(gate_pid)
    out["ws"] = {"n": len(socks), "fails": fails, "open_s": t_open, "before_mb": before[0], "mid_mb": mid[0],
                 "after_mb": after[0], "per_ws_kb": (mid[0] - before[0]) * 1024 / max(1, len(socks)),
                 "handles_before": h0, "handles_mid": mid[2], "handles_after": after[2],
                 "upstream_peak": st["ws_peak"], "echo_ok_of_50": ok}


async def limit_slow(env, gate_pid, out):
    res = {}
    for mode, port, hdr in (("direct", env.p["hermes"], ""), ("gate", env.p["gate"], f"Host: {HOST}\r\nX-Factory-Dev-User: {USER}\r\n")):
        await fetch_stats(env, reset=True)
        r, w = await raw_connect(port, rcvbuf=4096)
        w.write(f"GET /fast50 HTTP/1.1\r\n{hdr}{'Host: x' + chr(13) + chr(10) if mode == 'direct' else ''}Connection: close\r\n\r\n".encode())
        got, t0, samples = 0, time.perf_counter(), []
        mem0 = proc_info(gate_pid)[0]
        while time.perf_counter() - t0 < 12:
            got += len(await r.read(1024))
            await asyncio.sleep(1.0)  # ~1 KB/s
            if len(samples) < int(time.perf_counter() - t0):
                samples.append((proc_info(gate_pid)[0], (await fetch_stats(env))["fast50_sent"]))
        st = await fetch_stats(env)
        res[mode] = {"client_read_kb": got / 1024, "upstream_sent_mb": st["fast50_sent"] / 2**20, "gate_mb_delta": samples[-1][0] - mem0,
                     "active_up": st["fast50_active"]}
        w.close()
        for _ in range(20):  # does the upstream stream get released when the client goes away?
            await asyncio.sleep(0.25)
            if (await fetch_stats(env))["fast50_active"] == 0:
                break
        res[mode]["upstream_released_after_close"] = (await fetch_stats(env))["fast50_active"] == 0
    # 20 slow clients at once through the gate
    await fetch_stats(env, reset=True)
    mem0, clients = proc_info(gate_pid)[0], []
    for _ in range(20):
        clients.append(await raw_connect(env.p["gate"], rcvbuf=4096))
        clients[-1][1].write(f"GET /fast50 HTTP/1.1\r\nHost: {HOST}\r\nX-Factory-Dev-User: {USER}\r\nConnection: close\r\n\r\n".encode())
    for _ in range(8):
        for r, _w in clients:
            await r.read(1024)
        await asyncio.sleep(1)
    st = await fetch_stats(env)
    res["gate x20"] = {"upstream_sent_mb": st["fast50_sent"] / 2**20, "gate_mb_delta": proc_info(gate_pid)[0] - mem0}
    for _r, w in clients:
        w.close()
    out["slow"] = res


def bench_allow(out):
    import gate as gate_mod
    d = Path(tempfile.mkdtemp(prefix="loadallow-"))
    res = {}
    n = 50000

    def per_call(allow, k=n):
        t = time.perf_counter()
        for _ in range(k):
            allow("owner@example.com")
        return (time.perf_counter() - t) / k * 1e6  # microseconds

    plain = gate_mod.AllowList({"allowed_emails": ["owner@example.com"], "allowed_domains": []})
    res["no_file_us"] = per_call(plain)
    f = d / "allow.json"
    f.write_text(json.dumps({"allowed_emails": ["owner@example.com"], "allowed_domains": []}))
    old = time.time() - 3600
    os.utime(f, (old, old))  # not racy
    a = gate_mod.AllowList({"allow_file": str(f)})
    res["file_steady_us"] = per_call(a)
    st = os.stat
    t = time.perf_counter()
    for _ in range(n):
        st(f)
    res["os_stat_us"] = (time.perf_counter() - t) / n * 1e6
    # racy window: file modified < 2 s ago is re-read on every call
    f.write_text(json.dumps({"allowed_emails": ["owner@example.com"], "allowed_domains": []}))
    a = gate_mod.AllowList({"allow_file": str(f)})
    res["file_racy_small_us"] = per_call(a, 2000)
    saved, gate_mod.ALLOW_FILE_CHECK_SECONDS = gate_mod.ALLOW_FILE_CHECK_SECONDS, 0  # reference: the old behaviour, no rate limit
    a0 = gate_mod.AllowList({"allow_file": str(f)})
    res["file_racy_small_unthrottled_us"] = per_call(a0, 2000)
    gate_mod.ALLOW_FILE_CHECK_SECONDS = saved
    emails = [f"user{i:05d}@big-customer.example" for i in range(25000)]
    f.write_text(json.dumps({"allowed_emails": emails, "allowed_domains": []}))
    res["big_file_kb"] = f.stat().st_size / 1024
    a = gate_mod.AllowList({"allow_file": str(f)})
    res["file_racy_big_us"] = per_call(a, 500)
    gate_mod.ALLOW_FILE_CHECK_SECONDS = 0
    res["file_racy_big_unthrottled_us"] = per_call(gate_mod.AllowList({"allow_file": str(f)}), 50)
    gate_mod.ALLOW_FILE_CHECK_SECONDS = saved
    out["allow"] = res


async def allow_e2e(env, out):
    f = Path(env.tmp.name) / "allow.json"
    f.write_text(json.dumps({"allowed_emails": [USER], "allowed_domains": []}))
    old = time.time() - 3600
    os.utime(f, (old, old))
    pr = env.start_gate("gate", "egress", "model_relay", allow_file=str(f))  # fresh gate with the file
    await wait_port(env.p["gate"])
    ops = make_ops("gate", env.p)
    cell = await run_cell(ops["small GET"], 10, 4, pr.real_pid)
    out["allow_e2e"] = {"with_file": cell.row() | {"cpu": cell.cpu}}
    kill(pr)
    pr.wait(5)
    await asyncio.sleep(0.5)
    pr = env.start_gate("gate", "egress", "model_relay")
    await wait_port(env.p["gate"])
    cell = await run_cell(ops["small GET"], 10, 4, pr.real_pid)
    out["allow_e2e"]["without_file"] = cell.row() | {"cpu": cell.cpu}
    kill(pr)
    pr.wait(5)


# ================================================================== report

def f1(x):
    return "n/a" if x != x else f"{x:.1f}"


def render(out, dur):
    L = [f"# Gate load test", "",
         f"Generated by `uv run spike/load_gate.py` ({time.strftime('%Y-%m-%d %H:%M')}), {dur:g} s per cell.", "",
         "## Machine", "",
         f"- CPUs: {os.cpu_count()}  |  {platform.platform()}  |  Python {platform.python_version()}  |  aiohttp {aiohttp.__version__}",
         "- Loop: " + ("Windows ProactorEventLoop (the real gate runs on Linux/selector: expect different absolute numbers)" if os.name == "nt" else "default"),
         "- Gate, fakes and load generator are three separate processes on loopback; the load generator is one Python event loop, so "
         "at high concurrency it is itself a limit: compare gate against direct, not against zero.",
         "- Dev auth only: no JWT verification and no Clerk calls, so these numbers are a floor for gate overhead, not the Clerk path.", "",
         "## Added latency and throughput (direct vs through the gate)", "",
         "Latency = time to full response (small, 1 MB), time to first chunk (SSE, model relay), one round trip (websocket). "
         "Added = gate minus direct. mem = gate working set after the cell (peak in brackets), cpu = gate CPU as % of one core.", "",
         "| scenario | conc | req/s direct | req/s gate | p50 d/g (ms) | p95 d/g | p99 d/g | added p50/p95/p99 | stream total p50 d/g | errors gate | gate mem MB (peak) | cpu% | handles |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for (scen, conc), (d, g) in out["cells"].items():
        dr, gr = d.row(), g.row()
        errs = ",".join(f"{k}:{v}" for k, v in gr["errmap"].items()) or "0"
        derr = f" (direct errs {dr['errs']})" if dr["errs"] else ""
        L.append(f"| {scen} | {conc} | {dr['rps']:.0f} | {gr['rps']:.0f} | {f1(dr['p50'])}/{f1(gr['p50'])} | {f1(dr['p95'])}/{f1(gr['p95'])} | "
                 f"{f1(dr['p99'])}/{f1(gr['p99'])} | +{f1(gr['p50'] - dr['p50'])} / +{f1(gr['p95'] - dr['p95'])} / +{f1(gr['p99'] - dr['p99'])} | "
                 f"{f1(dr['tot50'])}/{f1(gr['tot50'])} | {errs}{derr} | {f1(g.mem)} ({f1(g.peak_ws)}) | {f1(g.cpu)} | {g.peak_h} |")
    e, w, sl, al, ae = out.get("egress"), out.get("ws"), out.get("slow"), out.get("allow"), out.get("allow_e2e")
    L += ["", "## Limits", ""]
    if e:
        L += [f"### Egress proxy cap (EGRESS_MAX = {e['cap']})", "",
              f"- {e['cap'] * 2} concurrent CONNECTs held open (2x cap): status counts {e['at_2x']}; a refusal comes back in "
              f"{f1(e['refusal_ms_p50'])} ms (p50), i.e. over-cap clients are refused at once, not queued.",
              f"- After the tunnels closed, a new CONNECT got {e['after_close']} (slots are released).",
              f"- {e['cap']} connections that send nothing (no credential needed to reach the egress port): a legitimate CONNECT got "
              f"{e['legit_while_silent_flood']}; slots came back after {f1(e['silent_flood_recovered_after_s'] if e['silent_flood_recovered_after_s'] is not None else float('nan'))} s "
              "(0 = never lost; head timeout 5 s, pre-head cap 4x).", ""]
    if w:
        L += ["### Idle websockets through the gate", "",
              f"- {w['n']} opened ({w['fails'] or 'no failures'}) in {w['open_s']:.1f} s; upstream saw peak {w['upstream_peak']}; echo ok on {w['echo_ok_of_50']}/50 sampled.",
              f"- gate working set {w['before_mb']:.0f} MB -> {w['mid_mb']:.0f} MB with them open = {w['per_ws_kb']:.0f} KB per websocket "
              f"(back to {w['after_mb']:.0f} MB after close); handles {w['handles_before']} -> {w['handles_mid']} -> {w['handles_after']}.", ""]
    if sl:
        L += ["### Slow-reading client (reads ~1 KB/s from a 50 MB upstream, 12 s)", "",
              "| path | client read KB | upstream sent MB | gate mem delta MB | upstream stream released after client left |", "|---|---|---|---|---|"]
        for k in ("direct", "gate"):
            s = sl[k]
            L.append(f"| {k} | {s['client_read_kb']:.0f} | {s['upstream_sent_mb']:.2f} | {s['gate_mb_delta']:+.1f} | {s['upstream_released_after_close']} |")
        s = sl["gate x20"]
        L += ["", f"- 20 slow clients at once through the gate: upstream sent {s['upstream_sent_mb']:.1f} MB in total, gate memory {s['gate_mb_delta']:+.1f} MB.", ""]
    if al:
        L += ["### Allow-file cost per request", "",
              f"- AllowList call: no file {al['no_file_us']:.2f} us; file, unchanged {al['file_steady_us']:.2f} us (a bare os.stat is {al['os_stat_us']:.2f} us). "
              "One stat() per ALLOW_FILE_CHECK_SECONDS (1 s) at most, not per request.",
              f"- File modified in the last 2 s (racy window), rate limited to one re-read per second: small file {al['file_racy_small_us']:.1f} us per call "
              f"(unthrottled, the old behaviour: {al['file_racy_small_unthrottled_us']:.0f} us); {al['big_file_kb']:.0f} KB file (25k emails) "
              f"{al['file_racy_big_us'] / 1000:.3f} ms per call averaged over a burst (unthrottled: {al['file_racy_big_unthrottled_us'] / 1000:.1f} ms)."]
        if ae:
            a, b = ae["with_file"], ae["without_file"]
            L.append(f"- End to end, small GET at 10 concurrent: with allow_file {a['rps']:.0f} req/s p50 {a['p50']:.1f} ms; without {b['rps']:.0f} req/s p50 {b['p50']:.1f} ms.")
        L.append("")
    return "\n".join(L)


# ================================================================== main

async def main_async(dur):
    env = Env()
    out = {"cells": {}}
    try:
        env.start_fakes()
        g = env.start_gate()
        await wait_port(env.p["gate"])
        await wait_port(env.p["model_relay"])
        gp = g.real_pid
        direct, via = make_ops("direct", env.p), make_ops("gate", env.p)
        t_start = time.time()
        for scen in direct:
            for conc in (1, 10, 50, 200):
                d = await run_cell(direct[scen], conc, dur)
                gc = await run_cell(via[scen], conc, dur, gp)
                out["cells"][(scen, conc)] = (d, gc)
                dr, gr = d.row(), gc.row()
                print(f"  {scen:28s} c={conc:<3d} direct {dr['rps']:7.0f}/s p50 {dr['p50']:7.1f}  gate {gr['rps']:7.0f}/s p50 {gr['p50']:7.1f} "
                      f"errs {gr['errs']}", flush=True)
        for name, fn in (("egress", limit_egress), ("ws", limit_ws), ("slow", limit_slow)):
            print("limit:", name, flush=True)
            await fn(env, gp, out)
        kill(g)
        g.wait(5)
        await asyncio.sleep(0.5)
        print("limit: allow-file", flush=True)
        bench_allow(out)
        await allow_e2e(env, out)
        print(f"total {time.time() - t_start:.0f} s", flush=True)
    finally:
        env.stop()
    report = render(out, dur)
    (ROOT / "data").mkdir(exist_ok=True)
    md = ROOT / "data" / "load_gate.md"
    old = md.read_text(encoding="utf-8") if md.exists() else ""
    if "## Before / after" in old:  # the hand-kept comparison with the pre-fix gate survives a rerun
        report += "\n" + old[old.index("## Before / after"):]
    md.write_text(report, encoding="utf-8")
    print("\n" + report)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dur", type=float, default=4.0, help="seconds per scenario cell")
    ap.add_argument("--fakes")
    ap.add_argument("--gate")
    a = ap.parse_args()
    if a.fakes:
        asyncio.run(run_fakes(json.loads(a.fakes)))
    elif a.gate:
        run_gate(a.gate)
    else:
        asyncio.run(main_async(a.dur))


if __name__ == "__main__":
    main()
