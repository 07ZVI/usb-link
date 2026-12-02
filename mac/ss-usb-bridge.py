#!/usr/bin/env python3
"""USB-only TCP bridge from Mac USB peer (10.6.9.2) to Quantumult X SS server."""
import argparse
import asyncio
import ipaddress
import re
import signal
import socket
import subprocess
import sys

FULL_DUPLEX_IDLE_SECONDS = 3600
HALF_CLOSE_IDLE_SECONDS = 300


def enable_keepalive(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


def detect_en0_ipv4() -> str:
    output = subprocess.check_output(["/sbin/ifconfig", "en0"], text=True)
    for line in output.splitlines():
        match = re.match(r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)\b", line)
        if match:
            return match.group(1)
    raise RuntimeError("Could not detect active IPv4 address on en0; pass --target-host explicitly.")


class RelayState:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.last_activity = loop.time()
        self.half_closed = asyncio.Event()

    def touch(self) -> None:
        self.last_activity = self.loop.time()


async def _cancel_task(task) -> None:
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, state: RelayState) -> None:
    read_task = None
    half_task = None
    try:
        while True:
            read_task = asyncio.create_task(reader.read(65536))
            while not read_task.done():
                if state.half_closed.is_set():
                    await asyncio.wait_for(asyncio.shield(read_task), timeout=HALF_CLOSE_IDLE_SECONDS)
                    break
                remaining = FULL_DUPLEX_IDLE_SECONDS - (state.loop.time() - state.last_activity)
                if remaining <= 0:
                    raise asyncio.TimeoutError
                half_task = asyncio.create_task(state.half_closed.wait())
                await asyncio.wait(
                    {read_task, half_task},
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                await _cancel_task(half_task)
                half_task = None
            chunk = await read_task
            read_task = None
            if not chunk:
                state.half_closed.set()
                if writer.can_write_eof():
                    writer.write_eof()
                return
            state.touch()
            writer.write(chunk)
            await asyncio.wait_for(writer.drain(), timeout=HALF_CLOSE_IDLE_SECONDS)
            state.touch()
    except asyncio.CancelledError:
        try:
            writer.close()
        except OSError:
            pass
        raise
    except (OSError, asyncio.TimeoutError):
        try:
            writer.close()
        except OSError:
            pass
    finally:
        await _cancel_task(half_task)
        await _cancel_task(read_task)


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    allowed_peer: str,
    target_host: str,
    target_port: int,
) -> None:
    peer = client_writer.get_extra_info("peername")
    peer_ip = peer[0] if isinstance(peer, tuple) and peer else ""
    if peer_ip != allowed_peer:
        client_writer.close()
        return

    enable_keepalive(client_writer)
    upstream_writer = None
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port), timeout=5.0
        )
        enable_keepalive(upstream_writer)
        state = RelayState(asyncio.get_running_loop())
        await asyncio.gather(
            pipe(client_reader, upstream_writer, state),
            pipe(upstream_reader, client_writer, state),
            return_exceptions=True,
        )
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        for w in (upstream_writer, client_writer):
            if w is not None:
                try:
                    w.close()
                except OSError:
                    pass


async def serve(args: argparse.Namespace) -> None:
    target_host = args.target_host or detect_en0_ipv4()
    ipaddress.IPv4Address(args.listen_host)
    ipaddress.IPv4Address(target_host)
    ipaddress.IPv4Address(args.allow_peer)

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, args.allow_peer, target_host, args.qx_port),
        host=args.listen_host,
        port=args.usb_port,
        backlog=128,
    )
    print(
        f"USB Link SS bridge listening on {args.listen_host}:{args.usb_port} -> {target_host}:{args.qx_port} (allow {args.allow_peer})",
        flush=True,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    async with server:
        await stop.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="Relay USB-only TCP traffic to Quantumult X SS server.")
    parser.add_argument("--listen-host", default="10.6.9.2")
    parser.add_argument("--usb-port", type=int, default=8890)
    parser.add_argument("--target-host", default="")
    parser.add_argument("--qx-port", type=int, default=8889)
    parser.add_argument("--allow-peer", default="10.6.9.1")
    args = parser.parse_args()
    try:
        asyncio.run(serve(args))
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
