#!/usr/bin/env python3
"""USB-only RFC 1928 SOCKS5 proxy on Mac (10.6.9.2:1080) routing outbound traffic via macOS (Quantumult X utun)."""
import argparse
import asyncio
import ipaddress
import signal
import socket
import struct


FULL_DUPLEX_IDLE_SECONDS = 3600
HALF_CLOSE_IDLE_SECONDS = 300


def enable_keepalive(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


def forbidden_target_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    usb_net = ipaddress.IPv4Network("10.6.9.0/24")
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in usb_net:
        return True
    return ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast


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


async def open_outbound(host: str, port: int):
    try:
        ip_obj = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM),
            timeout=5.0,
        )
        last_err = None
        for family, _, _, _, sockaddr in infos:
            addr_ip = ipaddress.ip_address(sockaddr[0].split("%")[0])
            if forbidden_target_ip(addr_ip):
                continue
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(sockaddr[0], port, family=family), timeout=8.0
                )
            except OSError as exc:
                last_err = exc
        raise OSError(last_err or "Target refused")
    else:
        if forbidden_target_ip(ip_obj):
            raise PermissionError("Target address forbidden")
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=8.0)


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    allowed_peer: str,
) -> None:
    peer = client_writer.get_extra_info("peername")
    peer_ip = peer[0] if isinstance(peer, tuple) and peer else ""
    if peer_ip != allowed_peer:
        client_writer.close()
        return

    upstream_writer = None
    try:
        hdr = await asyncio.wait_for(client_reader.readexactly(2), timeout=5.0)
        ver, nmethods = hdr[0], hdr[1]
        if ver != 5 or nmethods == 0:
            client_writer.close()
            return
        methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=5.0)
        if 0 not in methods:
            client_writer.write(b"\x05\xff")
            await client_writer.drain()
            client_writer.close()
            return
        client_writer.write(b"\x05\x00")
        await client_writer.drain()

        req = await asyncio.wait_for(client_reader.readexactly(4), timeout=5.0)
        rver, cmd, _, atyp = req
        if rver != 5:
            client_writer.close()
            return
        if cmd != 1:
            client_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            client_writer.close()
            return

        if atyp == 1:
            raw_addr = await asyncio.wait_for(client_reader.readexactly(4), timeout=5.0)
            host = str(ipaddress.IPv4Address(raw_addr))
        elif atyp == 3:
            alen = (await asyncio.wait_for(client_reader.readexactly(1), timeout=5.0))[0]
            if alen == 0:
                client_writer.close()
                return
            host = (await asyncio.wait_for(client_reader.readexactly(alen), timeout=5.0)).decode(
                "ascii", errors="strict"
            )
        elif atyp == 4:
            raw_addr = await asyncio.wait_for(client_reader.readexactly(16), timeout=5.0)
            host = str(ipaddress.IPv6Address(raw_addr))
        else:
            client_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            client_writer.close()
            return

        port = struct.unpack("!H", await asyncio.wait_for(client_reader.readexactly(2), timeout=5.0))[0]
        if port == 0:
            client_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            client_writer.close()
            return

        try:
            upstream_reader, upstream_writer = await open_outbound(host, port)
        except PermissionError:
            client_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            client_writer.close()
            return
        except OSError:
            client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            client_writer.close()
            return

        client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await client_writer.drain()

        enable_keepalive(client_writer)
        enable_keepalive(upstream_writer)
        state = RelayState(asyncio.get_running_loop())
        await asyncio.gather(
            pipe(client_reader, upstream_writer, state),
            pipe(upstream_reader, client_writer, state),
            return_exceptions=True,
        )
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeDecodeError, OSError):
        pass
    finally:
        for w in (upstream_writer, client_writer):
            if w is not None:
                try:
                    w.close()
                except OSError:
                    pass


async def serve(args: argparse.Namespace) -> None:
    ipaddress.IPv4Address(args.listen_host)
    ipaddress.IPv4Address(args.allow_peer)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, args.allow_peer),
        host=args.listen_host,
        port=args.port,
        backlog=256,
    )
    print(
        f"USB Link SOCKS5 bridge listening on {args.listen_host}:{args.port} (allow {args.allow_peer})",
        flush=True,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="USB-only SOCKS5 proxy routing through macOS (Quantumult X).")
    parser.add_argument("--listen-host", default="10.6.9.2")
    parser.add_argument("--port", type=int, default=1080)
    parser.add_argument("--allow-peer", default="10.6.9.1")
    args = parser.parse_args()
    try:
        asyncio.run(serve(args))
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
