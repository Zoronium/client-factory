"""Reach gate ports on the docker host from this PC: an SSH tunnel, or a plain local forwarder for FACTORY_DOCKER_HOST=local."""
import asyncio
import os
import socket
import subprocess
import sys
import time


def open_tunnel(ports):
    """ports: {port on this PC: port on the docker host's 127.0.0.1}. Returns a Popen to kill(), once every port accepts."""
    host = os.environ.get("FACTORY_DOCKER_HOST", "ssh://my-server").removeprefix("ssh://")
    if host == "local":
        args = [sys.executable, __file__, *(f"{here}:{there}" for here, there in ports.items())]
    else:
        args = ["ssh", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-N",
                *(x for here, there in ports.items() for x in ("-L", f"{here}:127.0.0.1:{there}")), host]
    tunnel = subprocess.Popen(args)
    for port in ports:
        for _ in range(100):
            if tunnel.poll() is not None:
                raise RuntimeError(f"the tunnel ended with {tunnel.returncode}")
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            tunnel.kill()
            raise RuntimeError(f"the tunnel port {port} did not open in time")
    return tunnel


async def forward(pairs):
    async def pipe(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    def handler(there):
        async def handle(reader, writer):
            try:
                up_reader, up_writer = await asyncio.open_connection("127.0.0.1", there)
            except OSError:
                return writer.close()
            await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))
        return handle
    servers = [await asyncio.start_server(handler(there), "127.0.0.1", here) for here, there in pairs]
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(forward([tuple(map(int, a.split(":"))) for a in sys.argv[1:]]))
