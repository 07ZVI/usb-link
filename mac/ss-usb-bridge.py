#!/usr/bin/env python3
"""USB-only TCP bridge from Mac USB peer (10.6.9.2) to Quantumult X SS server."""
import argparse
import asyncio
import ipaddress
import re
import signal
import subprocess
import sys


def detect_en0_ipv4() -> str:
    output = subprocess.check_output(["/sbin/ifconfig", "en0"], text=True)
    for line in output.splitlines():
        match = re.match(r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)\b", line)
        if match:
            return match.group(1)
    raise RuntimeError("Could not detect active IPv4 address on en0; pass --target-host explicitly.")


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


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

    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port), timeout=5.0
        )
    except (OSError, asyncio.TimeoutError):
        client_writer.close()
        return

    await asyncio.gather(
        pipe(client_reader, upstream_writer),
        pipe(upstream_reader, client_writer),
        return_exceptions=True,
    )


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
