"""Throwaway TLS reverse proxy for the Step 1 spike (stdlib only). Not the real auth gate."""

import asyncio
import html
import ssl

PICKER = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Demo sign-in</title>
<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:24rem;margin:12vh auto;padding:0 1rem}h1{font-size:1.4rem}
a{display:block;padding:.75rem 1rem;margin:.5rem 0;border:1px solid;border-radius:.6rem;text-decoration:none}a:focus-visible{outline:3px solid}</style>
<h1>Who is signing in?</h1><p>Demo only: real companies use Clerk or Cloudflare here. To switch person later, open /__demo/</p>LINKS"""


async def _pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def _refuse(writer, why):
    body = f"proxy: {why}\n".encode()
    writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
    await writer.drain()
    writer.close()


async def start(*, listen, upstream, public, log, certfile=None, keyfile=None, mode="rewrite", cookie=None, bearer=None, add_headers=None, people=()):
    """mode: rewrite (Host+Origin, proxy enforces both), preserve (touch neither), host-only.
    cookie: if set, the proxy holds the DSH session itself and the browser never sees it.
    bearer: if set (Hermes), the proxy adds this token: a Bearer header, and `token=` on websockets.
    add_headers: extra headers added to every request (e.g. the factory gate's dev identity header).
    people (demo only): emails to choose from on a first page; the choice, kept in a cookie, becomes the gate's dev identity header.
    No certfile: plain HTTP for a local demo; only this page's own http Origin is presented to the gate as https."""
    local = f"127.0.0.1:{upstream}"

    async def handle(reader, writer):
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            return writer.close()
        request, *lines = head.rstrip("\r\n").split("\r\n")
        headers = [tuple(part.strip() for part in line.split(":", 1)) for line in lines]
        values = {name.lower(): value for name, value in headers}
        method, target, _ = request.split(" ", 2)
        path = target.split("?")[0]  # never log a query: it may hold the launch token
        upgrade = values.get("upgrade", "").lower() == "websocket"

        if sum(name.lower() == "host" for name, _ in headers) != 1 or "transfer-encoding" in values:
            return await _refuse(writer, "ambiguous or chunked request")
        if mode == "rewrite":
            if values.get("host") != public:
                log.append((mode, method, path, "proxy 403 host"))
                return await _refuse(writer, "bad host")
            if "origin" in values and values["origin"] != f"https://{public}":
                log.append((mode, method, path, "proxy 403 origin"))
                return await _refuse(writer, "bad origin")

        extra = dict(add_headers or {})
        plain = not certfile and path == "/api/config"  # LibreChat tells its page its https address there; this demo is http
        if people:
            chosen = next((v for c in values.get("cookie", "").split(";") for k, _, v in [c.strip().partition("=")] if k == "demo_person"), "")
            pick = target.removeprefix("/__demo/") if target.startswith("/__demo/") else None
            if pick and pick.isdigit() and int(pick) < len(people):
                writer.write(f"HTTP/1.1 303 See Other\r\nLocation: /\r\nSet-Cookie: demo_person={pick}; Path=/; HttpOnly; SameSite=Lax\r\n"
                             "Connection: close\r\nContent-Length: 0\r\n\r\n".encode())
                await writer.drain()
                return writer.close()
            if not (chosen.isdigit() and int(chosen) < len(people)) or pick is not None:
                body = PICKER.replace("LINKS", "".join(f'<a href="/__demo/{i}">{html.escape(p)}</a>' for i, p in enumerate(people))).encode()
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n"
                             b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
                await writer.drain()
                return writer.close()
            extra["X-Factory-Dev-User"] = people[int(chosen)]

        if bearer and upgrade:
            target += ("&" if "?" in target else "?") + f"token={bearer}"
            request = f"{method} {target} HTTP/1.1"
        out = [request]
        for name, value in headers:
            low = name.lower()
            if low == "host" and mode in ("rewrite", "host-only"):
                value = local
            elif low == "origin" and not certfile and value == f"http://{public}":
                value = f"https://{public}"
            elif low == "origin" and mode == "rewrite":
                value = f"http://{local}"
            elif low == "cookie" and cookie:
                continue
            elif bearer and low in ("authorization", "x-hermes-session-token"):
                continue
            elif low == "connection" and not upgrade or low == "accept-encoding" and plain:
                continue
            out.append(f"{name}: {value}")
        if cookie:
            out.append(f"Cookie: {cookie}")
        if bearer:
            out.append(f"Authorization: Bearer {bearer}")
        out += [f"{name}: {value}" for name, value in extra.items()]
        if not upgrade:
            out.append("Connection: close")

        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", upstream)
        except OSError:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return writer.close()
        up_writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
        remaining = int(values.get("content-length", 0))
        while remaining:
            chunk = await reader.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
            up_writer.write(chunk)
            await up_writer.drain()

        try:
            response = (await up_reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        except (asyncio.IncompleteReadError, ConnectionError):  # the company is restarting
            body = (b"<!doctype html><title>Starting</title><p>Starting. This page goes on by itself.<script>setInterval(() => "
                    b"fetch('/__gate/health').then(r => r.ok && location.replace('/')), 1000)</script>")
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            return writer.close()
        status, *rlines = response.rstrip("\r\n").split("\r\n")
        log.append((mode, method, path, status.split(" ")[1] + (" ws" if upgrade else "")))
        if plain:
            body = (await up_reader.read()).replace(f"https://{public}".encode(), f"http://{public}".encode())
            up_reader = asyncio.StreamReader()
            up_reader.feed_data(body)
            up_reader.feed_eof()
            rlines = [x for x in rlines if not x.lower().startswith(("content-length:", "transfer-encoding:"))] + [f"Content-Length: {len(body)}"]
        kept = [status]
        for line in rlines:
            if line.lower().startswith("set-cookie:"):
                if cookie:
                    continue
                line += "; Secure" if certfile else ""
            if not certfile and line.lower().startswith("location:"):
                line = line.replace(f"https://{public}", f"http://{public}")
            kept.append(line)
        writer.write(("\r\n".join(kept) + "\r\n\r\n").encode("latin-1"))
        # Either side closing ends both: covers websockets and abandoned streams.
        await asyncio.gather(_pipe(up_reader, writer), _pipe(reader, up_writer))

    if not certfile:
        return await asyncio.start_server(handle, "127.0.0.1", listen)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certfile, keyfile)
    return await asyncio.start_server(handle, "127.0.0.1", listen, ssl=tls)
