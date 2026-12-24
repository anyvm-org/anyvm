"""--dns-server: option parsing and what is sent to each kind of guest."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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

    def run_set(self, rc, os_name="freebsd", used=TWO, error=None):
        proc = mock.Mock(returncode=rc)
        proc.communicate.side_effect = error
        with mock.patch.object(anyvm.subprocess, "Popen", return_value=proc) as popen, \
                mock.patch.object(anyvm, "log") as log:
            anyvm.set_guest_dns({"os": os_name, "dns_servers": TWO}, ["ssh", "vm"])
        self.assertEqual(popen.call_args[0][0], ["ssh", "vm", "sh"])
        proc.communicate.assert_called_once_with(
            input=anyvm.guest_dns_script(used).encode(), timeout=180)
        self.assertEqual(proc.kill.called, error is not None)
        self.assertEqual(proc.wait.called, error is not None)
        return log.call_args[0][0]

    def test_success_is_logged(self):
        self.assertEqual(self.run_set(0), "Guest DNS servers: 1.1.1.1 8.8.8.8")

    def test_failure_is_a_warning(self):
        self.assertTrue(self.run_set(1).startswith("Warning: "))

    def test_blissos_uses_the_first_server(self):
        self.assertEqual(self.run_set(0, "blissos", TWO[:1]), "Guest DNS servers: 1.1.1.1")

    def test_silent_guest_is_a_warning(self):
        error = subprocess.TimeoutExpired("ssh", 180)
        self.assertTrue(self.run_set(-9, error=error).startswith("Warning: "))


@unittest.skipUnless(os.name == "posix", "runs the script in sh")
class GuestScriptTest(unittest.TestCase):
    """The script itself, with its paths under a temporary directory and
    stubs for the commands that would change this machine."""
    PATHS = ("/system/bin/getprop", "/usr/local/etc/rc.bootup",
             "/boot/system/settings/network", "/etc/resolv.conf",
             "/run/systemd/resolved.conf.d")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.put("/etc/resolv.conf", "search lan\nnameserver 10.0.2.3\noptions edns0\n")
        for name in ("iptables", "rcctl", "sleep", "svcs"):
            self.stub(name)
        self.stub("systemctl", "exit 3")
        self.stub("uname", "echo Linux")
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

    def test_haiku(self):
        self.put("/boot/system/settings/network/resolv.conf", "nameserver 10.0.2.3\n")
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(self.get("/boot/system/settings/network/resolv.conf").split(),
                         ["nameserver", "1.1.1.1", "nameserver", "8.8.8.8"])
        self.assertIn("10.0.2.3", self.get("/etc/resolv.conf"))

    def test_openbsd(self):
        self.stub("uname", "echo OpenBSD")
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        self.assertIn("rcctl stop resolvd", calls)
        self.assertEqual(self.get("/etc/resolv.conf"), self.NEW)
        self.stub("rcctl", "exit 1")
        self.assertNotEqual(self.run_script()[0], 0)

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

    def test_systemd_resolved(self):
        self.stub("systemctl", "exit 0")
        self.addCleanup(os.umask, os.umask(0o077))
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        conf = "/run/systemd/resolved.conf.d/anyvm.conf"
        self.assertEqual(self.get(conf), "[Resolve]\nDNS=\nDNS=1.1.1.1 8.8.8.8\nDomains=~.\n")
        # the service does not run as root
        self.assertEqual(os.stat(self.root + conf).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(self.root + os.path.dirname(conf)).st_mode & 0o777, 0o755)
        self.assertEqual(calls[-1], "systemctl restart systemd-resolved")
        self.assertIn("10.0.2.3", self.get("/etc/resolv.conf"))
        self.stub("systemctl", '[ "$1" != restart ]')
        self.assertNotEqual(self.run_script()[0], 0)

    def test_systemd_resolved_not_configured(self):
        conf = "/run/systemd/resolved.conf.d/anyvm.conf"
        self.stub("systemctl", "exit 0")
        self.stub("mkdir", "exit 1")
        self.put(conf, "old")
        rc, calls = self.run_script()
        self.assertNotEqual(rc, 0)
        self.assertNotIn("systemctl restart systemd-resolved", calls)
        self.assertEqual(self.get(conf), "old")
        # a directory in place of the file
        os.remove(self.root + "/stub/mkdir")
        os.remove(self.root + conf)
        os.mkdir(self.root + conf)
        rc, calls = self.run_script()
        self.assertNotEqual(rc, 0)
        self.assertNotIn("systemctl restart systemd-resolved", calls)

    def test_android(self):
        self.put("/system/bin/getprop", "", 0o755)
        rc, calls = self.run_script()
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [
            "iptables -t nat -I OUTPUT -p {} --dport 53 -j DNAT "
            "--to-destination 1.1.1.1:53".format(p) for p in ("udp", "tcp")])
        self.stub("iptables", "exit 1")
        self.assertNotEqual(self.run_script()[0], 0)

    def test_read_only_resolv_conf(self):
        os.remove(self.root + "/etc/resolv.conf")
        os.mkdir(self.root + "/etc/resolv.conf")
        self.assertNotEqual(self.run_script()[0], 0)


class TelnetGuestTest(unittest.TestCase):
    def test_plan9(self):
        cmds = anyvm.telnet_dns_commands("plan9", TWO)
        self.assertIn("dns=1.1.1.1 dns=8.8.8.8", cmds[0])
        self.assertEqual(cmds[-1], "echo -n refresh >/net/dns")

    def test_nt(self):
        for name in anyvm.NT_TELNET_OSES:
            cmds = anyvm.telnet_dns_commands(name, TWO)
            self.assertIn('/v DhcpNameServer /d "1.1.1.1,8.8.8.8" /f', cmds[0])
            self.assertEqual(cmds[-1], "ipconfig /flushdns")

    def test_riscos(self):
        self.assertEqual(anyvm.telnet_dns_commands("riscos", TWO)[0],
                         "Set Inet$Resolvers 1.1.1.1 8.8.8.8")

    def test_redox(self):
        self.assertEqual(anyvm.telnet_dns_commands("redox", TWO),
                         ["echo 1.1.1.1 > /etc/net/dns"])

    def run_set(self, results):
        config = {"os": "redox", "dns_servers": TWO, "transport": "telnet",
                  "sshport": "10022", "debug": False}
        with mock.patch.object(anyvm, "telnet_exec_status", side_effect=results) as ex, \
                mock.patch.object(anyvm.time, "sleep"), \
                mock.patch.object(anyvm, "log") as log:
            anyvm.set_guest_dns(config, None)
        self.assertEqual(ex.call_args_list[0][0],
                         ("10022", "redox", "echo 1.1.1.1 > /etc/net/dns"))
        return log.call_args[0][0]

    def test_success_is_logged(self):
        self.assertEqual(self.run_set([(True, "", 0)]), "Guest DNS servers: 1.1.1.1")

    def test_failure_is_a_warning(self):
        self.assertTrue(self.run_set([(True, "", 1)]).startswith("Warning: "))
        self.assertTrue(self.run_set([(False, "", 255)] * 10).startswith("Warning: "))

    def test_refused_connection_is_retried(self):
        # redox: no listener for a moment after a session has ended
        self.assertEqual(self.run_set([(False, "", 255), (True, "", 0)]),
                         "Guest DNS servers: 1.1.1.1")

    def test_stops_at_the_first_failed_command(self):
        # plan9: the next command would copy the file that the first one makes
        config = {"os": "plan9", "dns_servers": TWO, "transport": "telnet",
                  "sshport": "10022", "debug": False}
        with mock.patch.object(anyvm, "telnet_exec_status", return_value=(True, "", 1)) as ex, \
                mock.patch.object(anyvm, "log") as log:
            anyvm.set_guest_dns(config, None)
        self.assertEqual(ex.call_count, 1)
        self.assertTrue(log.call_args[0][0].startswith("Warning: "))


if __name__ == "__main__":
    unittest.main()
