"""DNS server for the --dns-server tests.

    sudo python3 .github/fake_dns.py 127.0.0.53

It answers anyvm-dns.test with 203.0.113.53 and passes every other query on
to the server given. It listens on 127.0.0.1:53, which is 192.168.122.2:53
for a guest, so a guest that resolves the name uses --dns-server 192.168.122.2.

libslirp 4.9.6 and later send port 53 of 192.168.122.2 to the host's own DNS
servers instead. There, give another address of the host to listen on as the
second argument, outside 127.0.0.0/8, and the same one to --dns-server.
"""
import socket
import socketserver
import sys
import threading

NAME = b"\x09anyvm-dns\x04test\x00"
END = 12 + len(NAME) + 4


def answer(query, upstream):
    if query[12:12 + len(NAME)].lower() == NAME:
        is_a = query[END - 4:END - 2] == b"\x00\x01"
        data = (query[:2] + b"\x81\x80\x00\x01" + (b"\x00\x01" if is_a else b"\x00\x00")
                + b"\x00\x00\x00\x00" + query[12:END])
        if is_a:
            data += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x35"
        return data
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
        up.settimeout(5)
        up.sendto(query, (upstream, 53))
        try:
            return up.recv(65535)
        except OSError:
            return None


def reply(sock, query, client, upstream):
    data = answer(query, upstream)
    if data:
        sock.sendto(data, client)


class TcpHandler(socketserver.StreamRequestHandler):
    """getent on FreeBSD asks over TCP, several queries on one connection."""

    def handle(self):
        while True:
            size = self.rfile.read(2)
            data = size and answer(self.rfile.read(int.from_bytes(size, "big")), sys.argv[1])
            if not data:
                return
            self.wfile.write(len(data).to_bytes(2, "big") + data)


def main():
    address = (sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1", 53)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(address)
    tcp = socketserver.ThreadingTCPServer(address, TcpHandler)
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    while True:
        try:
            query, client = sock.recvfrom(65535)
        except ConnectionResetError:
            continue  # Windows: the client of an earlier answer had left
        threading.Thread(target=reply, args=(sock, query, client, sys.argv[1]),
                         daemon=True).start()


if __name__ == "__main__":
    main()
