import importlib.util
import itertools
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


def reset(n, conn):
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()


class SilentPortRoundsTests(unittest.TestCase):
    def rounds(self, on_connect, pace=0.3, limit=8):
        """(silent rounds, connections made), at most limit rounds"""
        made = []
        connect = socket.create_connection

        def create_connection(address, timeout):
            self.assertEqual(timeout, pace)
            made.append(connect(address, timeout))
            return made[-1]

        with ForwardedPort(on_connect) as port, \
                mock.patch.object(AV.socket, "create_connection", create_connection):
            rounds = AV.silent_port_rounds(port.port, pace)
            silent = list(itertools.islice(rounds, limit))
            rounds.close()
        self.assertEqual([sock.fileno() for sock in made], [-1] * len(made), "left open")
        self.assertEqual(silent, [True] * len(silent))
        return len(silent), len(made)

    def test_running_sshd(self):
        self.assertEqual(self.rounds(lambda n, conn: conn.sendall(BANNER)), (0, 1))

    def test_guest_that_answers_the_first_connection_late(self):
        def guest(n, conn):
            if n == 1:
                time.sleep(0.75)
                conn.sendall(BANNER)

        self.assertEqual(self.rounds(guest), (2, 2))

    def test_silent_guest(self):
        self.assertEqual(self.rounds(lambda n, conn: None), (8, 4))

    def test_guest_without_sshd(self):
        for name, guest in (("close", lambda n, conn: conn.close()), ("reset", reset)):
            with self.subTest(name):
                # 0: the reset can arrive before connect() has returned.
                self.assertIn(self.rounds(guest), [(0, 0), (0, 1)])

    def test_dead_qemu(self):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        self.assertEqual(list(AV.silent_port_rounds(port)), [])

    def test_connection_refused_later_on(self):
        first = mock.Mock()
        with mock.patch.object(AV.socket, "create_connection", side_effect=[first, ConnectionRefusedError()]), \
                mock.patch.object(AV.select, "select", return_value=([], [], [])):
            self.assertEqual(list(AV.silent_port_rounds(10022)), [True])
        first.close.assert_called_once_with()

    def test_too_many_open_files_for_select(self):
        with mock.patch.object(AV.select, "select", side_effect=ValueError):
            self.assertEqual(self.rounds(lambda n, conn: None), (0, 1))


class Slirp:
    """QEMU's user network in simulated time. It sends a SYN when it takes a
    connection, again after 6 s and then every 12 s, and drops the connection
    after 75 s. All of them go on when the client has closed its end."""

    REPEATS = (0, 6, 18, 30, 42, 54, 66)

    def __init__(self, network_up):
        self.now, self.network_up = 0.0, network_up
        self.taken = []  # when
        self.open = 0

    def create_connection(self, address, timeout):
        self.taken.append(self.now)
        self.open += 1
        return mock.Mock(at=self.now, **{"close.side_effect": self.closed})

    def closed(self):
        self.open -= 1

    def select(self, waiting, _write, _error, timeout):
        answers = [sock.at + after for sock in waiting for after in self.REPEATS
                   if max(self.network_up, self.now) <= sock.at + after < self.now + timeout]
        self.now = min(answers, default=self.now + timeout)
        return (waiting[:1] if answers else []), [], []

    def reached_guest(self):
        """How many connections come through once the network is up."""
        return sum(any(at + after >= self.network_up for after in self.REPEATS) for at in self.taken)

    def boot(self):
        with mock.patch.object(AV.socket, "create_connection", self.create_connection), \
                mock.patch.object(AV.select, "select", self.select):
            for _ in AV.silent_port_rounds(10022):
                pass


class SlirpTests(unittest.TestCase):
    def test_every_guest_is_noticed_and_none_gets_many_connections(self):
        for tenths in range(0, 3000, 7):
            slirp = Slirp(tenths / 10)
            with self.subTest(network_up=slirp.network_up):
                slirp.boot()
                self.assertGreaterEqual(slirp.now, slirp.network_up)
                self.assertLessEqual(slirp.now - slirp.network_up, 3)
                self.assertEqual(slirp.open, 0)
                # OpenSSH locks a client out at the 16th connection without a login.
                self.assertLess(slirp.reached_guest(), 14)
                # An ssh every 5 s, as before, brought more.
                self.assertLessEqual(len(slirp.taken), slirp.now // 5 + 2)


if __name__ == "__main__":
    unittest.main()
