import importlib.util
import socket
import struct
import threading
import time
import unittest
from pathlib import Path
from unittest import mock


def load_anyvm():
    spec = importlib.util.spec_from_file_location(
        "anyvm_boot_wait", str(Path(__file__).resolve().parents[1] / "anyvm.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AV = load_anyvm()
BANNER = b"SSH-2.0-OpenSSH_9.9\r\n"


class ForwardedPort:
    """The port QEMU forwards to the sshd of a guest. on_connect(n, conn) gets
    the n-th connection, on a thread of its own."""

    def __init__(self, on_connect):
        self.on_connect = on_connect
        self.connections = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn = self.listener.accept()[0]
            except OSError:
                return
            self.connections.append(conn)
            threading.Thread(target=self.on_connect, daemon=True,
                             args=(len(self.connections), conn)).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        # shutdown() wakes accept() up; not every system allows it here.
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        for conn in self.connections:
            conn.close()


class ForwardedPortReactsTests(unittest.TestCase):
    TIMEOUT = 3.0  # a new connection every 0.6 s

    def ask(self, on_connect, timeout=TIMEOUT):
        """(result, connections made), and self.took in seconds"""
        made = []
        connect = socket.create_connection

        def create_connection(address, limit):
            self.assertEqual(limit, timeout / 5)
            made.append(connect(address, limit))
            return made[-1]

        with ForwardedPort(on_connect) as port, \
                mock.patch.object(AV.socket, "create_connection", create_connection):
            start = time.monotonic()
            result = AV.forwarded_port_reacts(port.port, timeout)
            self.took = time.monotonic() - start
        self.assertEqual([sock.fileno() for sock in made], [-1] * len(made), "left open")
        return result, len(made)

    def test_running_sshd(self):
        self.assertEqual(self.ask(lambda n, conn: conn.sendall(BANNER)), (True, 1))

    def test_connection_from_before_the_guest_had_a_network_stays_silent(self):
        def guest(n, conn):
            if n == 3:  # the first after sshd is up
                conn.sendall(BANNER)

        self.assertEqual(self.ask(guest), (True, 3))
        self.assertLess(self.took, self.TIMEOUT)

    def test_slow_sshd_gets_the_whole_time(self):
        def guest(n, conn):
            if n == 1:
                time.sleep(2.1)
                conn.sendall(BANNER)

        reacts, made = self.ask(guest)
        self.assertIs(reacts, True)
        self.assertGreater(made, 1)
        self.assertGreater(self.took, 2)

    def test_silent_guest_gets_few_connections(self):
        self.assertEqual(self.ask(lambda n, conn: None), (False, 5))
        self.assertGreater(self.took, self.TIMEOUT - 0.2)

    def test_guest_without_sshd(self):
        def reset(n, conn):
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()

        for name, guest in (("close", lambda n, conn: conn.close()), ("reset", reset)):
            with self.subTest(name):
                # 0: the reset can arrive before connect() has returned.
                self.assertIn(self.ask(guest), [(True, 0), (True, 1)])

    def test_dead_qemu(self):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        start = time.monotonic()
        self.assertIs(AV.forwarded_port_reacts(port, 60), True)
        self.assertLess(time.monotonic() - start, 10)

    def test_too_many_open_files_for_select(self):
        with mock.patch.object(AV.select, "select", side_effect=ValueError):
            self.assertEqual(self.ask(lambda n, conn: None), (True, 1))


if __name__ == "__main__":
    unittest.main()
