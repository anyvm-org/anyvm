"""--dns-server: option parsing, the DHCP replies and the guests set from inside."""
import importlib.util
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import fake_dns

ANYVM = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "anyvm.py")
spec = importlib.util.spec_from_file_location("anyvm_dns_server", ANYVM)
anyvm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(anyvm)

TWO = ["1.1.1.1", "8.8.8.8"]


def cli(*args):
    # --dry-run: whatever the parser accepts, no VM is started.
    p = subprocess.run([sys.executable, ANYVM, "--os", "freebsd", "--dry-run"] + list(args),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=60)
    return p.returncode, p.stdout


class OptionTest(unittest.TestCase):
    def test_not_an_ipv4_address(self):
        for bad in ("dns.google", "1.1.1", "::1", "1.1.1.1;reboot", ""):
            rc, out = cli("--dns-server", bad)
            self.assertNotEqual(rc, 0, bad)
            self.assertIn("--dns-server needs an IPv4 address", out)

    def test_missing_value(self):
        rc, out = cli("--dns-server")
        self.assertNotEqual(rc, 0)
        self.assertIn("--dns-server needs an IPv4 address", out)

    def test_conflicts_with_ssh_port_off(self):
        rc, out = cli("--dns-server", "1.1.1.1", "--ssh-port", "off")
        self.assertNotEqual(rc, 0)
        self.assertIn("--ssh-port off conflicts with --dns-server", out)

    def test_conflicts_with_attach(self):
        rc, out = cli("--dns-server", "1.1.1.1", "--os", "redox", "--attach")
        self.assertNotEqual(rc, 0)
        self.assertIn("--dns-server conflicts with --attach", out)

    def test_conflicts_with_console(self):
        for flag in ("--console", "-c"):
            rc, out = cli("--dns-server", "1.1.1.1", flag)
            self.assertNotEqual(rc, 0)
            self.assertIn("--dns-server conflicts with --console", out)

    def test_conflicts_with_mon_off(self):
        rc, out = cli("--dns-server", "1.1.1.1", "--mon", "off")
        self.assertNotEqual(rc, 0)
        self.assertIn("--dns-server conflicts with --mon off", out)

    def test_repeated_option_keeps_the_order(self):
        class Parsed(Exception):
            pass
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["anyvm.py", "--os", "freebsd", "--data-dir", tmp,
                    "--status-file", os.path.join(tmp, "status.json"),
                    "--dns-server", "8.8.8.8", "--dns-server", "1.1.1.1"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(anyvm, "_QemuStatus", side_effect=Parsed) as status:
                self.assertRaises(Parsed, anyvm.main)
        self.assertEqual(status.call_args[0][0]["dns_servers"], ["8.8.8.8", "1.1.1.1"])

    def test_in_help(self):
        self.assertIn("--dns-server <ip>", cli("--help")[1])


def dhcp_reply(options, ports=(67, 68), ip_options=b"", room=312):
    """An Ethernet frame like the ones of libslirp: options, then padding."""
    udp = (ports[0].to_bytes(2, "big") + ports[1].to_bytes(2, "big") + b"\x01\x48\xab\xcd")
    ip = bytes([0x40 | (5 + len(ip_options) // 4)]) + b"\0" * 8 + b"\x11" + b"\0" * 10 + ip_options
    return (b"\xff" * 12 + b"\x08\x00" + ip + udp + b"\x02" + b"\0" * 235
            + b"\x63\x82\x53\x63" + options.ljust(room - 4, b"\0"))


ACK = b"\x35\x01\x05\x36\x04\xc0\xa8\x7a\x01"
NAK = b"\x35\x01\x06\x36\x04\xc0\xa8\x7a\x01"
GATEWAY = b"\x03\x04\xc0\xa8\x7a\x01"
OLD_DNS = b"\x06\x04\xc0\xa8\x7a\x03"
NEW_DNS = b"\x06\x08\x01\x01\x01\x01\x08\x08\x08\x08"
DAY = b"\x33\x04\x00\x01\x51\x80"
YEAR = b"\x33\x04\x01\xe1\x33\x80"


class DhcpReplyTest(unittest.TestCase):
    def check(self, before, after, **kwargs):
        new = anyvm.dhcp_reply_with_dns(dhcp_reply(before, **kwargs), TWO)
        expected = bytearray(dhcp_reply(after, **kwargs))
        udp = 34 + len(kwargs.get("ip_options", b""))
        expected[udp + 6:udp + 8] = b"\0\0"
        self.assertEqual(new, bytes(expected))

    def test_server_and_lease_are_replaced(self):
        self.check(ACK + OLD_DNS + DAY + GATEWAY + b"\xff",
                   ACK + GATEWAY + YEAR + NEW_DNS + b"\xff")

    def test_padding_and_ip_options(self):
        self.check(ACK + b"\0\0" + OLD_DNS + b"\0" + DAY + GATEWAY + b"\xff",
                   ACK + GATEWAY + YEAR + NEW_DNS + b"\xff", ip_options=b"\x01" * 4)

    def test_other_frames_stay(self):
        reply = dhcp_reply(ACK + OLD_DNS + b"\xff")
        for frame in (
                b"", reply[:33], reply[:60], reply[:280],
                reply[:12] + b"\x08\x06" + reply[14:],  # ARP
                reply[:23] + b"\x06" + reply[24:],  # TCP
                dhcp_reply(ACK + OLD_DNS + b"\xff", ports=(68, 67)),
                dhcp_reply(ACK + OLD_DNS + b"\xff", ports=(53, 68)),
                reply[:278] + b"\0" * 4 + reply[282:],  # no magic cookie
                dhcp_reply(NAK + b"\xff")):  # names no server
            self.assertEqual(anyvm.dhcp_reply_with_dns(frame, TWO), frame)

    def test_no_room(self):
        frame = dhcp_reply(ACK + OLD_DNS + b"\xff", room=4 + 23)
        self.assertEqual(anyvm.dhcp_reply_with_dns(frame, TWO), frame)

    def test_cut_off_option(self):
        for end in (b"\x0c", b"\x0c\xffabc"):
            options = ACK + OLD_DNS + end
            for room in (len(options), 312):
                frame = dhcp_reply(options, room=4 + room)
                self.assertEqual(len(anyvm.dhcp_reply_with_dns(frame, TWO)), len(frame))


class FilterTest(unittest.TestCase):
    """The filter, with this test in the place of QEMU."""

    def connect(self, dns_filter):
        socks = []
        for listener in dns_filter.listeners:
            sock = socket.create_connection(listener.getsockname(), timeout=20)
            self.addCleanup(sock.close)
            socks.append(sock)
        return socks

    def new_filter(self):
        return anyvm._DnsFilter(TWO)

    @staticmethod
    def packed(frame):
        return len(frame).to_bytes(4, "big") + frame

    @staticmethod
    def read(sock, size):
        data = b""
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                break
            data += part
        return data

    def test_frames_pass_and_the_reply_is_changed(self):
        dns_filter = self.new_filter()
        for _ in range(2):  # QEMU is started a second time when the boot fails
            dns_filter.changed = False
            out, back = self.connect(dns_filter)
            other = self.packed(b"x" * 1500)
            out.sendall(other)
            self.assertEqual(self.read(back, len(other)), other)
            self.assertFalse(dns_filter.changed)
            reply = dhcp_reply(ACK + OLD_DNS + b"\xff")
            expected = self.packed(anyvm.dhcp_reply_with_dns(reply, TWO)) + other
            self.assertIn(NEW_DNS, expected)
            data = self.packed(reply) + other
            for piece in (data[:2], data[2:300], data[300:]):
                out.sendall(piece)
                time.sleep(0.05)
            self.assertEqual(self.read(back, len(expected)), expected)
            self.assertTrue(dns_filter.changed)
            out.close()
            back.close()

    def test_does_not_wait_for_the_reader(self):
        # QEMU does not read while it writes: nothing may be stuck then.
        out, back = self.connect(self.new_filter())
        frame = self.packed(b"y" * 60000)
        for _ in range(400):
            out.sendall(frame)
        self.assertEqual(len(self.read(back, 400 * len(frame))), 400 * len(frame))

    def test_qemu_args(self):
        dns_filter = self.new_filter()
        args = dns_filter.qemu_args()
        self.assertEqual(args[::2], ["-chardev", "-chardev", "-object"])
        for arg, listener in zip(args[1::2], dns_filter.listeners):
            self.assertTrue(arg.endswith(",host=127.0.0.1,port={}".format(listener.getsockname()[1])))
        self.assertIn(",id={},".format(dns_filter.name), args[-1])
        self.assertNotEqual(self.new_filter().name, dns_filter.name)

    def run_stop(self, replies):
        dns_filter = self.new_filter()
        with mock.patch.object(anyvm, "_qmon_send", side_effect=replies) as send:
            dns_filter.stop("4444")
            dns_filter.stop("4444")
        self.assertEqual(send.call_args[0],
                         ("4444", "qom-set /objects/{} status off".format(dns_filter.name)))
        return dns_filter.active, send.call_count

    def test_stop(self):
        done = "QEMU monitor\n(qemu) qom-set /objects/anyvmdns status off\n(qemu) "
        self.assertEqual(self.run_stop([done]), (False, 1))
        # the monitor serves one client at a time
        self.assertEqual(self.run_stop(["", "QEMU monitor\n(qemu) ", done]), (False, 3))
        self.assertEqual(self.run_stop(["QEMU monitor\n(qemu) "] * 10), (True, 10))
        # another VM has this monitor port
        failed = done.replace("off\n", "off\nError: no such object\n")
        self.assertEqual(self.run_stop([failed] * 2), (True, 2))
        self.assertEqual(self.run_stop([None, None]), (True, 2))  # QEMU has ended


class WhichWayTest(unittest.TestCase):
    def test_static(self):
        for os_name, builder, static in (
                ("freebsd", "2.3.2", False),
                ("opnsense", "9.9.9", True), ("redox", "9.9.9", True),
                ("libernt", "9.9.9", True), ("reactos", "2.0.3", False),
                ("netbsd", "2.3.2", True), ("netbsd", "v2.3.2", True), ("netbsd", "", True),
                ("netbsd", "2.3.3", False), ("netbsd", "2.4.0", False),
                ("omnios", "2.1.4", True), ("omnios", "2.1.5", False),
                ("tribblix", "2.0.8", True), ("tribblix", "2.1.0", False)):
            with self.subTest(os_name=os_name, builder=builder):
                self.assertEqual(anyvm.dns_is_static(
                    {"os": os_name, "release": "", "builder": builder}), static)

    def test_static_openindiana(self):
        for release, static in (("202510", True), ("202510-build", True), ("202604", False),
                                ("202604-build", False), ("202610", False)):
            with self.subTest(release=release):
                self.assertEqual(anyvm.dns_is_static(
                    {"os": "openindiana", "release": release, "builder": "2.1.6"}), static)


class SshGuestTest(unittest.TestCase):
    def test_servers_in_order(self):
        self.assertIn("set -- 1.1.1.1 8.8.8.8\n", anyvm.guest_dns_script(TWO))

    def test_waits_for_the_end_of_the_opnsense_boot(self):
        script = anyvm.guest_dns_script(TWO)
        self.assertLess(script.index("pgrep -f /usr/local/etc/rc"), script.index('>"$f"'))

    @unittest.skipUnless(shutil.which("sh"), "no sh")
    def test_is_valid_sh(self):
        p = subprocess.run(["sh", "-n"], input=anyvm.guest_dns_script(TWO).encode())
        self.assertEqual(p.returncode, 0)

    def run_set(self, rc, error=None):
        proc = mock.Mock(returncode=rc)
        proc.communicate.side_effect = error
        with mock.patch.object(anyvm.subprocess, "Popen", return_value=proc) as popen, \
                mock.patch.object(anyvm, "log") as log:
            anyvm.set_guest_dns({"os": "netbsd", "dns_servers": TWO}, ["ssh", "vm"])
        self.assertEqual(popen.call_args[0][0], ["ssh", "vm", "sh"])
        proc.communicate.assert_called_once_with(
            input=anyvm.guest_dns_script(TWO).encode(), timeout=180)
        self.assertEqual(proc.kill.called, error is not None)
        self.assertEqual(proc.wait.called, error is not None)
        return log.call_args[0][0]

    def test_success_is_logged(self):
        self.assertEqual(self.run_set(0), "Guest DNS servers: 1.1.1.1 8.8.8.8")

    def test_failure_is_a_warning(self):
        self.assertTrue(self.run_set(1).startswith("Warning: "))

    def test_silent_guest_is_a_warning(self):
        error = subprocess.TimeoutExpired("ssh", 180)
        self.assertTrue(self.run_set(-9, error=error).startswith("Warning: "))


@unittest.skipUnless(os.name == "posix", "runs the script in sh")
class GuestScriptTest(unittest.TestCase):
    """The script itself, with its paths under a temporary directory and
    stubs for the commands that would change this machine."""
    PATHS = ("/usr/local/etc/rc.bootup", "/etc/resolv.conf")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.put("/etc/resolv.conf", "search lan\nnameserver 10.0.2.3\noptions edns0\n")
        for name in ("sleep", "svcs"):
            self.stub(name)
        self.stub("uname", "echo NetBSD")
        self.stub("pgrep", "exit 1")

    def put(self, path, text, mode=0o644):
        path = self.root + path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def get(self, path):
        with open(self.root + path) as f:
            return f.read()

    def stub(self, name, body=""):
        self.put("/stub/" + name, "#!/bin/sh\necho \"{0} $*\" >>'{1}/calls'\n{2}\n".format(
            name, self.root, body), 0o755)

    def run_script(self):
        script = anyvm.guest_dns_script(TWO)
        for path in self.PATHS:
            self.assertIn(path, script)
            script = script.replace(path, self.root + path)
        env = dict(os.environ, PATH=self.root + "/stub:" + os.environ["PATH"])
        rc = subprocess.run(["sh"], input=script.encode(), env=env, timeout=60).returncode
        try:
            calls = self.get("/calls").splitlines()
        except FileNotFoundError:
            calls = []
        return rc, calls

    NEW = "nameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch lan\noptions edns0\n"

    def test_resolv_conf(self):
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)

    def test_no_resolv_conf_yet(self):
        os.remove(self.root + "/etc/resolv.conf")
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(self.get("/etc/resolv.conf").split(),
                         ["nameserver", "1.1.1.1", "nameserver", "8.8.8.8"])

    def test_solaris(self):
        # svcs has no answer at first, then one service after the other is ready
        self.stub("uname", "echo SunOS")
        for location, waits in (("online", 3), ("disabled", 2), ("absent", 2)):
            with self.subTest(location=location):
                self.put("/calls", "")
                self.stub("svcs", """n=$(grep -c 'svcs .*svc:/network/dns/client:default' '{}/calls')
[ $n -gt 1 ] || exit 1
case "{} $*" in
*' svc:/network/dns/client:default') echo online ;;
*' svc:/milestone/multi-user-server:default') [ $n -gt 2 ] && echo online || echo 'offline*' ;;
'online '*' svc:/network/location:default') [ $n -gt 3 ] && echo online || echo 'online*' ;;
'disabled '*' svc:/network/location:default') echo disabled ;;
*) exit 1 ;;
esac
""".format(self.root, location))
                rc, calls = self.run_script()
                self.assertEqual(rc, 0)
                self.assertEqual(calls.count("sleep 1"), waits)
                self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)
                self.put("/etc/resolv.conf", "search lan\nnameserver 10.0.2.3\noptions edns0\n")

    def test_solaris_wait_is_bounded(self):
        self.stub("uname", "echo SunOS")
        self.stub("svcs", "echo disabled")
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        self.assertEqual(calls.count("sleep 1"), 60)
        self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)

    def test_opnsense(self):
        # two rounds with the boot scripts still running
        self.put("/usr/local/etc/rc.bootup", "")
        self.stub("pgrep", "[ $(grep -c pgrep '{}/calls') -le 2 ]".format(self.root))
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        self.assertEqual(calls.count("sleep 1"), 2)
        self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)

    def test_opnsense_wait_is_bounded(self):
        self.put("/usr/local/etc/rc.bootup", "")
        self.stub("pgrep")
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        self.assertEqual(calls.count("sleep 1"), 60)
        self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)

    def test_read_only_resolv_conf(self):
        os.remove(self.root + "/etc/resolv.conf")
        os.mkdir(self.root + "/etc/resolv.conf")
        self.assertNotEqual(self.run_script()[0], 0)


class TelnetGuestTest(unittest.TestCase):
    def run_set(self, results, os_name="redox"):
        config = {"os": os_name, "dns_servers": TWO, "transport": "telnet",
                  "sshport": "10022", "debug": False}
        with mock.patch.object(anyvm, "telnet_exec_status", side_effect=results) as ex, \
                mock.patch.object(anyvm.time, "sleep"), \
                mock.patch.object(anyvm, "log") as log:
            anyvm.set_guest_dns(config, None)
        self.commands = [call[0] for call in ex.call_args_list]
        return log.call_args[0][0]

    def test_redox(self):
        self.run_set([(True, "", 0)])
        self.assertEqual(self.commands, [("10022", "redox", "echo 1.1.1.1 > /etc/net/dns")])

    def test_libernt(self):
        self.assertEqual(self.run_set([(True, "", 0)], "libernt"),
                         "Guest DNS servers: 1.1.1.1 8.8.8.8")
        self.assertEqual(len(self.commands), 1)
        self.assertIn('/v DhcpNameServer /d "1.1.1.1,8.8.8.8" /f) && ipconfig /flushdns',
                      self.commands[0][2])

    def test_success_is_logged(self):
        self.assertEqual(self.run_set([(True, "", 0)]), "Guest DNS servers: 1.1.1.1")

    def test_failure_is_a_warning(self):
        self.assertTrue(self.run_set([(True, "", 1)]).startswith("Warning: "))
        self.assertTrue(self.run_set([(False, "", 255)] * 10).startswith("Warning: "))

    def test_refused_connection_is_retried(self):
        # redox: no listener for a moment after a session has ended
        self.assertEqual(self.run_set([(False, "", 255), (True, "", 0)]),
                         "Guest DNS servers: 1.1.1.1")


class FakeDnsTest(unittest.TestCase):
    """The DNS server of the CI (fake_dns.py)."""

    def test_client_that_left_does_not_stop_it(self):
        # Windows reports a client that did not wait for its answer this way.
        query = b"\x12\x34" + b"\0" * 10 + fake_dns.NAME + b"\0\x01\0\x01"
        sock = mock.Mock()
        sock.recvfrom.side_effect = [ConnectionResetError(10054, "reset"),
                                     (query, ("127.0.0.1", 5353)), KeyboardInterrupt]
        with mock.patch.object(fake_dns.socket, "socket", return_value=sock), \
                mock.patch.object(sys, "argv", ["fake_dns.py", "192.0.2.1"]), \
                mock.patch.object(fake_dns.socketserver, "ThreadingTCPServer") as tcp, \
                mock.patch.object(fake_dns.threading, "Thread") as thread:
            with self.assertRaises(KeyboardInterrupt):
                fake_dns.main()
        tcp.assert_called_once_with(("127.0.0.1", 53), fake_dns.TcpHandler)
        self.assertEqual([c[1]["target"] for c in thread.call_args_list],
                         [tcp.return_value.serve_forever, fake_dns.reply])
        self.assertEqual(thread.call_args[1]["args"],
                         (sock, query, ("127.0.0.1", 5353), "192.0.2.1"))
        self.assertEqual(thread.return_value.start.call_count, 2)

    def test_listens_on_the_address_given(self):
        for args, address in (([], "127.0.0.1"), (["10.53.0.1"], "10.53.0.1")):
            sock = mock.Mock()
            sock.recvfrom.side_effect = KeyboardInterrupt
            with mock.patch.object(fake_dns.socket, "socket", return_value=sock), \
                    mock.patch.object(sys, "argv", ["fake_dns.py", "192.0.2.1"] + args), \
                    mock.patch.object(fake_dns.socketserver, "ThreadingTCPServer") as tcp, \
                    mock.patch.object(fake_dns.threading, "Thread"):
                with self.assertRaises(KeyboardInterrupt):
                    fake_dns.main()
            sock.bind.assert_called_once_with((address, 53))
            tcp.assert_called_once_with((address, 53), fake_dns.TcpHandler)

    def test_other_names_go_to_the_upstream_server(self):
        query = b"\0" * 12 + b"\x05other\x04test\0" + b"\0\x01\0\x01"
        client = ("127.0.0.1", 5353)
        for received, sent in ((b"reply", [mock.call(b"reply", client)]),
                               (socket.timeout(), [])):
            sock = mock.Mock()
            with mock.patch.object(fake_dns.socket, "socket") as upstream:
                up = upstream.return_value.__enter__.return_value
                up.recv.side_effect = [received]
                fake_dns.reply(sock, query, client, "192.0.2.1")
            up.sendto.assert_called_once_with(query, ("192.0.2.1", 53))
            self.assertEqual(sock.sendto.mock_calls, sent)

    def test_several_queries_on_one_tcp_connection(self):
        # getent on FreeBSD: AAAA first, then A
        head = b"\x12\x34\x01\x00\x00\x01" + b"\0" * 6 + fake_dns.NAME
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), fake_dns.TcpHandler) as server, \
                mock.patch.object(sys, "argv", ["fake_dns.py", "192.0.2.1"]):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            with socket.create_connection(server.server_address, 10) as conn, \
                    conn.makefile("rwb") as stream:
                answers = []
                for query in (head + b"\0\x1c\0\x01", head + b"\0\x01\0\x01"):
                    stream.write(len(query).to_bytes(2, "big") + query)
                    stream.flush()
                    answers.append(stream.read(int.from_bytes(stream.read(2), "big")))
            server.shutdown()
        self.assertEqual([a[6:8] for a in answers], [b"\0\0", b"\0\x01"])
        self.assertTrue(answers[1].endswith(bytes([203, 0, 113, 53])))


if __name__ == "__main__":
    unittest.main()
