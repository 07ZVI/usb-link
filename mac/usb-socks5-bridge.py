#!/usr/bin/env python3
"""USB-only RFC 1928 SOCKS5 proxy on Mac (10.6.9.2:1080) routing outbound traffic via macOS (Quantumult X utun)."""
import argparse
import asyncio
import ipaddress
import signal
import socket
import struct


def forbidden_target_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    usb_net = ipaddress.IPv4Network("10.6.9.0/24")
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in usb_net:
        return True
    return ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast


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


async def open_outbound(host: str, port: int):
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM),
            timeout=5.0,
        )
        last_err = None
        for family, _, _, _, sockaddr in infos:
            addr_ip = ipaddress.ip_address(sockaddr[0])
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

        await asyncio.gather(
            pipe(client_reader, upstream_writer),
            pipe(upstream_reader, client_writer),
            return_exceptions=True,
        )
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeDecodeError, OSError):
        try:
            client_writer.close()
        except OSError:
            pass
    finally:
        if upstream_writer is not None:
            try:
                upstream_writer.close()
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
