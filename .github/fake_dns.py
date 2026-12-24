"""DNS server for the --dns-server tests.

    sudo python3 .github/fake_dns.py 127.0.0.53

It answers anyvm-dns.test with 203.0.113.53 and passes every other query on
to the server given. It listens on 127.0.0.1:53, which is 192.168.122.2:53
for a guest, so a guest that resolves the name uses --dns-server 192.168.122.2.
"""
import socket
import sys
import threading

NAME = b"\x09anyvm-dns\x04test\x00"
END = 12 + len(NAME) + 4


def reply(sock, query, client, upstream):
    if query[12:12 + len(NAME)].lower() == NAME:
        is_a = query[END - 4:END - 2] == b"\x00\x01"
        data = (query[:2] + b"\x81\x80\x00\x01" + (b"\x00\x01" if is_a else b"\x00\x00")
                + b"\x00\x00\x00\x00" + query[12:END])
        if is_a:
            data += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x35"
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
            up.settimeout(5)
            up.sendto(query, (upstream, 53))
            try:
                data = up.recv(65535)
            except OSError:
                return
    sock.sendto(data, client)


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 53))
    while True:
        query, client = sock.recvfrom(65535)
        threading.Thread(target=reply, args=(sock, query, client, sys.argv[1]),
                         daemon=True).start()


if __name__ == "__main__":
    main()
