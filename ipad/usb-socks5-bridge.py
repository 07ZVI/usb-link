import ipaddress
import select
import socket
import socketserver
import struct
import urllib.request

def read(s, n):
    data = bytearray()
    while len(data) < n:
        block = s.recv(n - len(data))
        if not block:
            raise EOFError("client closed")
        data.extend(block)
    return bytes(data)

def send_reply(sock, code):
    sock.sendall(bytes((5, code, 0, 1)) + bytes(6))

USB_NET = ipaddress.IPv4Network("10.6.9.0/24")
FULL_DUPLEX_IDLE_SECONDS = 3600
HALF_CLOSE_IDLE_SECONDS = 300

def forbidden_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in USB_NET:
        return True
    return ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.is_loopback

def connect_public(host, port):
    last = None
    for family, kind, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(addr[0].split("%")[0])
        if forbidden_ip(ip):
            continue
        s = socket.socket(family, kind, proto)
        try:
            s.settimeout(6)
            s.connect(addr)
            return s
        except OSError as exc:
            last = exc
            s.close()
    raise OSError(str(last or "no suitable address"))

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        if self.client_address[0] != "10.6.9.1":
            return
        uploaded = downloaded = 0
        host = "handshake"
        try:
            client.settimeout(10)
            ver, n = read(client, 2)
            if ver != 5 or n == 0 or 0 not in read(client, n):
                client.sendall(bytes((5, 255))); return
            client.sendall(bytes((5, 0)))
            ver, cmd, _, kind = read(client, 4)
            if ver != 5 or cmd != 1:
                send_reply(client, 7); return
            if kind == 3:
                alen = read(client, 1)[0]
                if alen == 0:
                    return
                host = read(client, alen).decode("ascii")
            elif kind in (1, 4):
                host = str(ipaddress.ip_address(read(client, 4 if kind == 1 else 16)))
            else:
                send_reply(client, 8); return
            port, = struct.unpack("!H", read(client, 2))
            if port == 0:
                send_reply(client, 2); return
            try:
                remote = connect_public(host, port)
            except OSError:
                send_reply(client, 5); raise
            with remote:
                send_reply(client, 0)
                for sock in (client, remote):
                    try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                    except OSError: pass
                    sock.settimeout(60)
                readers = [client, remote]
                while readers:
                    idle_limit = FULL_DUPLEX_IDLE_SECONDS if len(readers) == 2 else HALF_CLOSE_IDLE_SECONDS
                    ready, _, _ = select.select(readers, [], [], idle_limit)
                    if not ready: break
                    for src in ready:
                        dst = remote if src is client else client
                        data = src.recv(65536)
                        if not data:
                            readers.remove(src)
                            try: dst.shutdown(socket.SHUT_WR)
                            except OSError: pass
                            continue
                        dst.sendall(data)
                        if src is client: uploaded += len(data)
                        else: downloaded += len(data)
        except Exception as e:
            print(host, type(e).__name__, str(e), flush=True)
        finally:
            if host != "handshake": print(host, "sent", uploaded, "received", downloaded, flush=True)

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

with Server(("10.6.9.3", 1096), Handler) as server:
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open("https://www.google.com/generate_204", timeout=8) as r:
            print("iPad direct", r.status, flush=True)
    except Exception as e: print("iPad direct", type(e).__name__, str(e), flush=True)
    print("READY 10.6.9.3:1096", flush=True)
    server.serve_forever()
