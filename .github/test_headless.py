import contextlib
import hashlib
import importlib.util
import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ANYVM = os.path.join(os.path.dirname(HERE), "anyvm.py")


def load_anyvm():
    spec = importlib.util.spec_from_file_location("anyvm_under_test", ANYVM)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "argv", ["anyvm.py"]):
        spec.loader.exec_module(module)
    return module


AV = load_anyvm()
# MainHeadlessTests.setUp replaces it; some tests need the real one.
REAL_QEMU_HAS_ACCEL = AV.qemu_has_accel


class QemuSupervisorTests(unittest.TestCase):
    command = ["qemu-system-x86_64", "-machine", "pc,accel=kvm"]

    def setUp(self):
        self.supervisor = AV._QemuSupervisor("unix:/tmp/monitor", 3, "unused.log", None)
        self.proc = mock.Mock(pid=42, returncode=None)
        self.proc.poll.return_value = None

    def attach_fake_process(self):
        self.supervisor.proc = self.proc
        self.supervisor.command = self.command

    def test_installs_handlers_before_starting_qemu(self):
        handlers = {}
        original_handler = object()

        def signal_handler(signum, handler):
            handlers[signum] = handler
            return original_handler

        def launch(command, sockets, **kwargs):
            self.assertTrue(self.supervisor.starting)
            for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGBREAK"):
                if hasattr(signal, name):
                    self.assertIn(getattr(signal, name), handlers)
            stop = handlers[signal.SIGTERM]
            stop(signal.SIGTERM, None)
            self.assertTrue(self.supervisor.stop_requested)
            self.assertFalse(self.supervisor.force_now)
            stop(signal.SIGTERM, None)
            self.assertTrue(self.supervisor.force_now)
            self.proc.poll.return_value = 0
            return self.proc

        with mock.patch.object(AV.signal, "signal", signal_handler), \
                mock.patch.object(AV, "_fatal_hooks", []), \
                mock.patch.object(AV, "launch_qemu", side_effect=launch) as launch_qemu:
            try:
                with self.assertRaises(AV._AnyvmStopRequest):
                    self.supervisor.launch(self.command, [])
                self.assertIs(self.supervisor.proc, self.proc)
                self.assertFalse(self.supervisor.starting)
                launch_qemu.assert_called_once()
            finally:
                self.supervisor.close()
        self.assertIs(handlers[signal.SIGTERM], original_handler)

    def test_first_stop_request_unwinds_and_second_forces(self):
        with self.assertRaises(AV._AnyvmStopRequest):
            self.supervisor._request_stop(signal.SIGTERM, None)
        self.assertTrue(self.supervisor.stop_requested)
        self.assertFalse(self.supervisor.force_now)
        self.supervisor._request_stop(signal.SIGTERM, None)
        self.assertTrue(self.supervisor.force_now)
        with self.assertRaises(AV._AnyvmStopRequest):
            self.supervisor._check_stop()

    def test_second_signal_during_shutdown_forces_without_unwinding(self):
        self.attach_fake_process()
        with self.assertRaises(AV._AnyvmStopRequest):
            self.supervisor._request_stop(signal.SIGTERM, None)

        def send(*args, **kwargs):
            self.assertTrue(self.supervisor.stopping)
            self.supervisor._request_stop(signal.SIGTERM, None)
            return True

        with mock.patch.object(AV, "_qmon_send", side_effect=send), \
                mock.patch.object(AV.time, "sleep") as sleep, \
                mock.patch.object(self.supervisor, "_start_draining"), \
                mock.patch.object(AV, "log"):
            self.assertEqual(self.supervisor.stop(), 124)
        sleep.assert_not_called()
        self.proc.kill.assert_called_once_with()
        self.assertEqual(self.supervisor.outcome, (124, "forced"))

    def test_acpi_off_forces_shutdown_without_waiting_for_guest(self):
        self.attach_fake_process()
        self.supervisor.command = ["qemu-system-x86_64", "-machine", "pc,acpi=off"]
        with mock.patch.object(AV, "_qmon_send") as send, \
                mock.patch.object(AV.time, "sleep") as sleep, \
                mock.patch.object(self.supervisor, "_start_draining"), \
                mock.patch.object(AV, "log") as log:
            self.assertEqual(self.supervisor.stop(), 124)
        send.assert_not_called()
        sleep.assert_not_called()
        self.proc.kill.assert_called_once_with()
        log.assert_any_call("QEMU forced stop (PID 42) because ACPI is off.")

    def test_retries_until_acpi_command_is_sent(self):
        self.attach_fake_process()
        now = [0.0]
        attempts = []

        def sleep(seconds):
            now[0] += seconds

        def send(monitor, command, **options):
            self.assertEqual(monitor, "unix:/tmp/monitor")
            self.assertEqual(command, "system_powerdown")
            self.assertNotIn("send_only", options)
            attempts.append(now[0])
            # None: the monitor was not reachable yet; "": sent, empty reply.
            return "" if len(attempts) == 2 else None

        self.proc.poll.side_effect = lambda: 0 if now[0] >= 1.4 else None
        with mock.patch.object(AV.time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(AV.time, "sleep", sleep), \
                mock.patch.object(AV, "_qmon_send", side_effect=send), \
                mock.patch.object(self.supervisor, "_start_draining"), \
                mock.patch.object(AV, "log"):
            self.assertEqual(self.supervisor.stop(), 0)
        self.assertEqual(self.supervisor.outcome, (0, "clean"))
        self.assertEqual(len(attempts), 2)
        self.assertAlmostEqual(attempts[1] - attempts[0], 1.0, delta=0.21)
        self.proc.kill.assert_not_called()

    def test_monitor_error_counts_as_not_sent_and_is_retried(self):
        self.attach_fake_process()
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        self.proc.poll.side_effect = lambda: 0 if now[0] >= 1.4 else None
        with mock.patch.object(AV.time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(AV.time, "sleep", sleep), \
                mock.patch.object(AV, "_qmon_send",
                                  side_effect=[ConnectionResetError("reset"), ""]) as send, \
                mock.patch.object(self.supervisor, "_start_draining"), \
                mock.patch.object(AV, "log"):
            self.assertEqual(self.supervisor.stop(), 0)
        self.assertEqual(self.supervisor.outcome, (0, "clean"))
        self.assertEqual(send.call_count, 2)
        self.proc.kill.assert_not_called()

    def test_exit_reason_requires_both_a_sent_command_and_zero_exit(self):
        for sent, exit_code in ((False, 0), (True, 7)):
            with self.subTest(sent=sent, exit_code=exit_code):
                self.attach_fake_process()
                self.proc.poll.side_effect = [None, None, exit_code]
                # _qmon_send returns the reply ("" when empty) or None when it could not send.
                with mock.patch.object(AV, "_qmon_send", return_value=("" if sent else None)) as send, \
                        mock.patch.object(self.supervisor, "_start_draining"), \
                        mock.patch.object(AV, "log"):
                    self.assertEqual(self.supervisor.stop(), exit_code)
                self.assertEqual(self.supervisor.outcome, (exit_code, "qemu-exit"))
                send.assert_called_once()
                self.proc.kill.assert_not_called()

    def test_shutdown_deadline_forces_stop(self):
        self.attach_fake_process()
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        with mock.patch.object(AV.time, "monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(AV.time, "sleep", sleep), \
                mock.patch.object(AV, "_qmon_send", return_value=None) as send, \
                mock.patch.object(self.supervisor, "_start_draining"), \
                mock.patch.object(AV, "log"):
            self.assertEqual(self.supervisor.stop(), 124)
        self.assertEqual(self.supervisor.outcome, (124, "forced"))
        self.assertGreaterEqual(send.call_count, 2)
        self.assertAlmostEqual(now[0], 3.0)
        self.proc.kill.assert_called_once_with()
        self.proc.wait.assert_called_once_with(timeout=10)

    def test_abort_bounds_wait_after_sigkill(self):
        self.attach_fake_process()
        self.proc.wait.side_effect = subprocess.TimeoutExpired(self.command, 10)
        with mock.patch.object(AV, "log") as log:
            self.supervisor.abort()
        self.proc.kill.assert_called_once_with()
        self.proc.wait.assert_called_once_with(timeout=10)
        log.assert_any_call("QEMU (PID 42) did not exit within 10 s of SIGKILL.")


class QemuStatusTests(unittest.TestCase):
    def make_status(self, path, arch=""):
        return AV._QemuStatus({
            "status_file": str(path), "ssh_disabled": False,
            "qmon": "4400", "qmp": None, "os": "alpine", "release": "3.23",
            "arch": arch, "serialport": "", "sshport": "2222", "supervise": True,
        }, serial_log="vm.serial.log", hostfwd_specs=[])

    def test_atomic_json_uses_a_fresh_same_directory_temp_each_time(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            status = self.make_status(path)
            sources = []
            real_replace = os.replace

            def replace(source, target):
                source = Path(source)
                self.assertEqual(Path(target), path)
                self.assertEqual(source.parent, path.parent)
                self.assertTrue(source.name.startswith(path.name + "."))
                pending = source.read_text(encoding="ascii")
                self.assertEqual(pending, json.dumps(json.loads(pending), sort_keys=True, indent=2))
                if sources:
                    self.assertEqual(json.loads(path.read_text(encoding="ascii"))["state"], "starting")
                else:
                    self.assertFalse(path.exists())
                sources.append(source)
                real_replace(source, target)

            with mock.patch.object(AV.os, "replace", side_effect=replace):
                status.write("starting")
                status.write("booting", qemu_pid=42)
            self.assertEqual(len(set(sources)), 2)
            self.assertEqual(list(Path(directory).iterdir()), [path])
            data = json.loads(path.read_text(encoding="ascii"))
            self.assertEqual((data["state"], data["qemu_pid"]), ("booting", 42))

    def test_replace_error_preserves_status_and_removes_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            status = self.make_status(path)
            status.write("booting", qemu_pid=42)
            original = path.read_bytes()
            with mock.patch.object(AV.os, "replace", side_effect=PermissionError("denied")), \
                    mock.patch.object(AV, "log") as log:
                status.failed()
                status.write("running")
            self.assertFalse(status.failed_written)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(directory).iterdir()), [path])
            log.assert_called_once()
            self.assertIn("denied", log.call_args.args[0])

    @unittest.skipIf(AV.IS_WINDOWS, "POSIX permission bits required")
    def test_status_file_mode_follows_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            previous = os.umask(0o027)
            try:
                self.assertTrue(self.make_status(path).write("starting"))
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_temp_name_collision_picks_another_name(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            taken = Path(directory, "vm.json.{}.tmp".format((b"\x01" * 6).hex()))
            taken.write_bytes(b"someone else's file")
            with mock.patch.object(AV.os, "urandom", side_effect=[b"\x01" * 6, b"\x02" * 6]):
                self.assertTrue(self.make_status(path).write("starting"))
            self.assertEqual(taken.read_bytes(), b"someone else's file")
            self.assertEqual(json.loads(path.read_text(encoding="ascii"))["state"], "starting")
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()),
                             sorted([path.name, taken.name]))

    def test_temp_name_collisions_give_up_with_a_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            taken = Path(directory, "vm.json.{}.tmp".format((b"\x01" * 6).hex()))
            taken.write_bytes(b"someone else's file")
            with mock.patch.object(AV.os, "urandom", return_value=b"\x01" * 6) as urandom, \
                    mock.patch.object(AV, "log") as log:
                self.assertFalse(self.make_status(path).write("starting"))
            self.assertEqual(urandom.call_count, 10)
            self.assertFalse(path.exists())
            self.assertEqual(taken.read_bytes(), b"someone else's file")
            log.assert_called_once()
            self.assertIn("could not write --status-file", log.call_args.args[0])

    def test_abandoned_fails_only_records_that_never_got_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            for state, expected in (("starting", "failed"), ("booting", "failed"),
                                    ("running", "running"), ("stopped", "stopped")):
                with self.subTest(state=state):
                    status = self.make_status(path)
                    status.write(state)
                    status.abandoned()
                    self.assertEqual(json.loads(path.read_text(encoding="ascii"))["state"], expected)
            unwritten = self.make_status(Path(directory, "never.json"))
            unwritten.data["state"] = "starting"
            unwritten.abandoned()
            self.assertFalse(Path(directory, "never.json").exists())

    def test_supervisor_close_preserves_successfully_written_failed_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            status = self.make_status(path)
            supervisor = AV._QemuSupervisor("4400", 3, "unused.log", status)
            supervisor.proc = mock.Mock(pid=42)
            supervisor.proc.poll.return_value = 1
            status.write("booting", qemu_pid=42)
            status.failed()
            original = path.read_bytes()
            supervisor.close()
            self.assertTrue(status.failed_written)
            self.assertEqual(path.read_bytes(), original)
            data = json.loads(original)
            self.assertEqual((data["state"], data["exit_code"], data["stop_reason"]),
                             ("failed", 1, "error"))

    def test_effective_acceleration_for_fixed_tcg_machines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vm.json")
            for arch in ("", "riscv64", "sparc64", "armv7", "loongarch64", "powerpc", "alpha"):
                with self.subTest(arch=arch):
                    status = self.make_status(path, arch)
                    status.booted(mock.Mock(pid=42), QemuSupervisorTests.command)
                    data = json.loads(path.read_text(encoding="ascii"))
                    self.assertEqual(data["arch"], arch or "x86_64")
                    self.assertEqual(data["accel"], "tcg" if arch else "kvm")


class UnixSocketPathTests(unittest.TestCase):
    def test_launch_preserves_socket_if_live_probe_is_denied(self):
        endpoint = mock.MagicMock()
        endpoint.connect.side_effect = PermissionError("denied")
        with mock.patch.object(AV, "unix_socket_exists", return_value=True), \
                mock.patch.object(AV.socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True), \
                mock.patch.object(AV.socket, "socket", return_value=endpoint), \
                mock.patch.object(AV.os, "unlink") as unlink, \
                mock.patch.object(AV.subprocess, "Popen") as popen, \
                contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit):
            AV.launch_qemu(["unused"], [("--qmp", "qmp.sock")])
        endpoint.settimeout.assert_called_once_with(1)
        self.assertIn("--qmp could not check whether Unix socket qmp.sock is in use: denied",
                      output.getvalue())
        unlink.assert_not_called()
        popen.assert_not_called()

    def test_normalizes_path_and_refuses_non_socket(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(AV, "IS_WINDOWS", False):
            path = Path(directory, "monitor.sock")
            self.assertEqual(AV.validate_unix_socket_path("--mon", os.path.join(directory, ".", path.name)),
                             str(path))
            path.write_text("keep", encoding="ascii")
            output = io.StringIO()
            with contextlib.redirect_stderr(output), self.assertRaises(SystemExit) as error:
                AV.validate_unix_socket_path("--mon", str(path))
            self.assertEqual(error.exception.code, 1)
            self.assertIn("refuses to replace a non-socket", output.getvalue())
            self.assertEqual(path.read_text(encoding="ascii"), "keep")

    def test_refuses_missing_parent_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(AV, "IS_WINDOWS", False):
            path = Path(directory, "missing", "monitor.sock")
            with contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit):
                AV.validate_unix_socket_path("--qmp", str(path))
            self.assertIn("--qmp Unix socket parent directory does not exist", output.getvalue())
            path = Path(directory, "monitor.sock")
            with mock.patch.object(AV.os, "lstat", return_value=mock.Mock(st_mode=stat.S_IFLNK)), \
                    contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit):
                AV.validate_unix_socket_path("--mon", str(path))
            self.assertIn("--mon refuses to replace a non-socket", output.getvalue())

    def test_windows_refuses_unix_sockets(self):
        with mock.patch.object(AV, "IS_WINDOWS", True), \
                contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit) as error:
            AV.validate_unix_socket_path("--qmp", "/tmp/monitor")
        self.assertEqual(error.exception.code, 1)
        self.assertIn("not supported on Windows hosts", output.getvalue())

    def test_validates_encoded_socket_path_length(self):
        for platform_name, limit in (("linux", 108), ("darwin", 104)):
            path = "/tmp/x" + "\u00e9" * ((limit - 6) // 2)
            self.assertLess(len(path), limit)
            self.assertEqual(len(path.encode("utf-8")), limit)
            with self.subTest(platform=platform_name), \
                    mock.patch.object(AV, "IS_WINDOWS", False), \
                    mock.patch.object(AV.sys, "platform", platform_name), \
                    mock.patch.object(AV.os.path, "abspath", return_value=path), \
                    mock.patch.object(AV.os.path, "isdir", return_value=True), \
                    mock.patch.object(AV.os, "fsencode", side_effect=lambda value: value.encode("utf-8")), \
                    mock.patch.object(AV, "unix_socket_exists"), \
                    contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit) as error:
                AV.validate_unix_socket_path("--qmp", path)
            self.assertEqual(error.exception.code, 1)
            self.assertIn("--qmp", output.getvalue())
            self.assertIn(str(limit), output.getvalue())

    def test_accepts_socket_path_one_byte_under_the_limit(self):
        for platform_name, limit in (("linux", 108), ("darwin", 104)):
            path = "/tmp/" + "s" * (limit - 6)
            self.assertEqual(len(path.encode("utf-8")), limit - 1)
            with self.subTest(platform=platform_name), \
                    mock.patch.object(AV, "IS_WINDOWS", False), \
                    mock.patch.object(AV.sys, "platform", platform_name), \
                    mock.patch.object(AV.os.path, "abspath", return_value=path), \
                    mock.patch.object(AV.os.path, "isdir", return_value=True), \
                    mock.patch.object(AV.os, "fsencode", side_effect=lambda value: value.encode("utf-8")), \
                    mock.patch.object(AV, "unix_socket_exists", return_value=False):
                self.assertEqual(AV.validate_unix_socket_path("--qmp", path), path)


@unittest.skipIf(AV.IS_WINDOWS or not hasattr(socket, "AF_UNIX"), "POSIX Unix socket support required")
class UnixMonitorTests(unittest.TestCase):
    def exchange(self, response, keep_open=False, **options):
        with tempfile.TemporaryDirectory(prefix="av-", dir="/tmp") as directory, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            path = os.path.join(directory, "mon")
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(3)
            got = []
            errors = []
            client_done = threading.Event()
            returned_before_close = []

            def serve():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        with conn.makefile("rb") as requests:
                            got.append(requests.readline())
                        if response:
                            conn.sendall(response)
                        if keep_open:
                            returned_before_close.append(client_done.wait(3))
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                result = AV._qmon_send("unix:" + path, "info status", **options)
            finally:
                client_done.set()
                thread.join(4)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(got, [b"info status\n"])
            if keep_open:
                self.assertEqual(returned_before_close, [True])
            return result

    def test_returns_clean_reply(self):
        self.assertEqual(self.exchange(b"\x1b[1mQEMU\r\n(qemu) "), "QEMU\n(qemu) ")

    def test_returns_empty_reply_at_eof(self):
        self.assertEqual(self.exchange(b""), "")

    def test_returns_empty_reply_at_idle_timeout(self):
        self.assertEqual(self.exchange(b"", keep_open=True, timeout=0.05), "")

    def test_returns_when_the_prompt_is_back(self):
        start = AV.time.monotonic()
        reply = self.exchange(b"QEMU\r\n(qemu) info status\r\nrunning\r\n(qemu) ", keep_open=True)
        self.assertEqual(reply, "QEMU\n(qemu) info status\nrunning\n(qemu) ")
        self.assertLess(AV.time.monotonic() - start, 1)

    def test_no_other_prompt_ends_the_reply(self):
        start = AV.time.monotonic()
        self.exchange(b"QEMU\r\n(qemu) info block\r\nfile: a (qemu) b\r\n", keep_open=True, timeout=0.3)
        self.assertGreater(AV.time.monotonic() - start, 0.25)

    def test_connection_refusal_returns_none(self):
        with tempfile.TemporaryDirectory(prefix="av-", dir="/tmp") as directory, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            path = os.path.join(directory, "mon")
            listener.bind(path)
            self.assertIsNone(AV._qmon_send("unix:" + path, "info status", total_timeout=0.5))

    def test_launch_refuses_live_socket(self):
        with tempfile.TemporaryDirectory(prefix="av-", dir="/tmp") as directory, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            path = os.path.join(directory, "mon")
            listener.bind(path)
            listener.listen(1)
            with mock.patch.object(AV.subprocess, "Popen") as popen, \
                    contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit) as error:
                AV.launch_qemu(["unused"], [("--mon", path)])
            self.assertEqual(error.exception.code, 1)
            self.assertIn("--mon {} is in use by a running process.".format(path), output.getvalue())
            self.assertTrue(stat.S_ISSOCK(os.lstat(path).st_mode))
            popen.assert_not_called()

    def test_launch_removes_stale_socket(self):
        with tempfile.TemporaryDirectory(prefix="av-", dir="/tmp") as directory:
            path = os.path.join(directory, "qmp")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
                stale.bind(path)
            self.assertTrue(stat.S_ISSOCK(os.lstat(path).st_mode))
            with mock.patch.object(AV.os, "umask", return_value=0o022) as umask, \
                    mock.patch.object(AV.subprocess, "Popen") as popen:
                self.assertIs(AV.launch_qemu(["unused"], [("--qmp", path)]), popen.return_value)
            self.assertFalse(os.path.lexists(path))
            self.assertEqual(umask.call_args_list, [mock.call(0o077), mock.call(0o022)])
            popen.assert_called_once_with(["unused"])


class MainHeadlessTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.data_dir = self.root / "data"
        self.image = self.root / "image.qcow2"
        self.image.write_bytes(b"local test image")
        self.firmware = self.root / "firmware.fd"
        self.firmware.write_bytes(b"local firmware")
        self.seed = self.root / "seed,data.img"
        self.seed.write_bytes(b"local seed")
        self.status_path = self.root / "status.json"
        self.qemu_bin = str(self.root / "bin" / "qemu")
        self.kvm_exists = False
        self.kvm_writable = False
        original_exists = os.path.exists
        original_access = os.access

        def exists(path):
            return self.kvm_exists if path == "/dev/kvm" else original_exists(path)

        def access(path, mode):
            return self.kvm_writable if path == "/dev/kvm" else original_access(path, mode)

        self.stack.enter_context(mock.patch.dict(os.environ, {
            "GOOGLE_CLOUD_SHELL": "false", "HOME": str(self.root), "USERPROFILE": str(self.root)}))
        self.patch(AV, "IS_WINDOWS", False)
        self.patch(AV.platform, "system", mock.Mock(return_value="Linux"))
        self.patch(AV.platform, "machine", mock.Mock(return_value="x86_64"))
        self.patch(AV.os.path, "exists", mock.Mock(side_effect=exists))
        self.patch(AV.os, "access", mock.Mock(side_effect=access))
        self.patch(AV.os, "cpu_count", mock.Mock(return_value=4))
        self.patch(AV, "host_total_mem_mb", mock.Mock(return_value=2048))
        self.patch(AV, "setup_download_proxy", mock.Mock())
        self.patch(AV, "is_browser_available", mock.Mock(return_value=True))
        self.patch(AV, "open_vnc_page", mock.Mock())
        self.free_port = self.patch(AV, "get_free_port",
                                    mock.Mock(side_effect=lambda start=10022, end=None: start))
        self.private_ips = self.patch(AV, "get_private_ips", mock.Mock(return_value=["192.168.1.25"]))
        self.patch(AV, "is_port_available", mock.Mock(return_value=True))
        self.patch(AV, "qemu_has_accel", mock.Mock(return_value=True))
        self.port_rounds = self.patch(AV, "silent_port_rounds", mock.Mock(side_effect=lambda _: iter(())))
        self.patch(AV, "qemu_version", mock.Mock(return_value=(11, 0)))
        self.patch(AV, "host_is_amd_hyperv_guest", mock.Mock(return_value=False))
        self.patch(AV, "check_qemu_audio_backend", mock.Mock(return_value=False))
        self.patch(AV.time, "sleep", mock.Mock())
        for name in ("download_file", "download_optional_parts", "check_url_exists",
                     "fetch_url_content_ex", "fetch_release_index_text"):
            self.patch(AV, name, self.forbidden(name))
        self.find_qemu = self.patch(AV, "find_qemu", mock.Mock(return_value=self.qemu_bin))
        self.which = self.patch(AV.shutil, "which", mock.Mock(side_effect=lambda name: name))
        self.launch = self.patch(AV, "launch_qemu", self.forbidden("VM launch"))
        self.popen = self.patch(AV.subprocess, "Popen", self.forbidden("subprocess"))
        self.patch(AV.subprocess, "call", self.forbidden("subprocess.call"))
        self.patch(AV.subprocess, "check_output", mock.Mock(return_value=b"QEMU emulator version 11.0.0\n"))
        self.patch(AV, "run_qemu_probe", mock.Mock(return_value=b"QEMU emulator version 11.0.0\n"))

    def patch(self, target, name, replacement):
        return self.stack.enter_context(mock.patch.object(target, name, replacement))

    @staticmethod
    def forbidden(operation):
        return mock.Mock(side_effect=AssertionError("Unexpected {}".format(operation)))

    def invoke(self, *args, os_name="alpine"):
        stdout = io.StringIO()
        stderr = io.StringIO()
        argv = ["anyvm.py", "--os", os_name, "--data-dir", str(self.data_dir)] + list(args)
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            try:
                code = AV.main()
            except SystemExit as exit_request:
                code = exit_request.code
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_cli_error(self, args, expected):
        code, _, stderr = self.invoke(*args)
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "Error: {}\n".format(expected))
        self.find_qemu.assert_not_called()
        self.launch.assert_not_called()

    def dry_run(self, *args, os_name="alpine", local=True):
        local_args = ("--qcow2", str(self.image)) if local else ()
        code, stdout, stderr = self.invoke("--dry-run", *local_args, *args, os_name=os_name)
        self.assertEqual((code, stderr), (0, ""))
        last_line = stdout.splitlines()[-1]
        argv = json.loads(last_line)["qemu"]
        self.assertEqual(last_line, json.dumps({"qemu": argv}))
        self.assertTrue(all(isinstance(arg, str) for arg in argv))
        self.launch.assert_not_called()
        return argv

    @staticmethod
    def options(argv, option):
        return [argv[index + 1] for index, arg in enumerate(argv[:-1]) if arg == option]

    def test_parse_conflicts(self):
        cases = [
            (("--serial", "OFF", "--vnc", "console"), "--serial off conflicts with --vnc console."),
            (("--serial", "off", "--console"), "--serial off conflicts with --console."),
            (("--dry-run", "--attach"), "--dry-run conflicts with --attach."),
            (("--status-file", str(self.root / "status.json"), "--attach"),
             "--status-file conflicts with --attach."),
            (("--require-accel", "--tcg"), "--require-accel conflicts with --tcg."),
            (("--shutdown-timeout-sec", "5"), "--shutdown-timeout-sec requires --supervise."),
        ]
        for flag, values in (
                ("-v", ("host:guest",)), ("-- <cmd>", ("uname",)),
                ("--sync-time", ()), ("--accept-vm-ssh", ()),
                ("--ssh-name", ("guest",)), ("--host-ssh-port", ("22",)),
                ("--attach", ()), ("--sync", ("scp",))):
            arg = "--" if flag == "-- <cmd>" else flag
            cases.append((("--sshport", "OFF", arg) + values,
                          "--ssh-port off conflicts with {}.".format(flag)))
        for flag, values in (("--detach", ()), ("--console", ()), ("--", ("uname",)),
                             ("--attach", ()), ("--mon", ("off",))):
            label = {"--": "-- <cmd>", "--mon": "--mon off"}.get(flag, flag)
            cases.append((("--supervise", flag) + values,
                          "--supervise conflicts with {}.".format(label)))
        for flag in ("--public", "--public-ssh", "--public-vnc", "--remote-vnc"):
            cases.append((("--loopback-only", flag), "--loopback-only conflicts with {}.".format(flag)))
        cases.append((("--loopback-only", "--remote-vnc", "cf"),
                      "--loopback-only conflicts with --remote-vnc."))
        for args, expected in cases:
            with self.subTest(args=args):
                self.assert_cli_error(args, expected)

    def test_invalid_values(self):
        missing_dir = self.root / "missing"
        missing_seed = missing_dir / "seed.img"
        same_socket = self.root / "monitor.sock"
        cases = [
            (("--mon",), "--mon requires a port, off, or unix:<path>."),
            (("--qmp",), "--qmp requires a Unix socket path."),
            (("--seed",), "--seed requires a file path."),
            (("--seed", str(missing_seed)),
             "--seed file does not exist or is not a regular file: {}".format(missing_seed)),
            (("--status-file",), "--status-file requires a file path."),
            (("--status-file", ""), "--status-file requires a file path."),
            (("--status-file", str(missing_dir / "status.json")),
             "--status-file parent directory does not exist: {}".format(missing_dir)),
            (("--mon", "unix:"), "--mon requires a Unix socket path."),
            (("--qmp", ""), "--qmp requires a Unix socket path."),
            (("--mon", "unix:" + str(missing_dir / "monitor.sock")),
             "--mon Unix socket parent directory does not exist: {}".format(missing_dir)),
            (("--qmp", str(missing_dir / "qmp.sock")),
             "--qmp Unix socket parent directory does not exist: {}".format(missing_dir)),
            (("--mon", "unix:" + str(same_socket), "--qmp", str(same_socket)),
             "--mon and --qmp require different Unix socket paths."),
        ]
        cases.extend((("--supervise", "--shutdown-timeout-sec", value),
                      "--shutdown-timeout-sec requires a positive integer (seconds).")
                     for value in ("", "-1", "0", "abc"))
        for args, expected in cases:
            with self.subTest(args=args):
                self.assert_cli_error(args, expected)

    def test_socket_flags_refused_on_windows(self):
        with mock.patch.object(AV, "IS_WINDOWS", True):
            self.assert_cli_error(("--mon", "unix:" + str(self.root / "mon")),
                                  "--mon Unix sockets are not supported on Windows hosts.")
            self.assert_cli_error(("--qmp", str(self.root / "qmp")),
                                  "--qmp Unix sockets are not supported on Windows hosts.")

    def test_checksum_argument_validation(self):
        for flag, valid, malformed in (
                ("--qcow2-sha256", "0" * 64, "00"),
                ("--qcow2-sha512", "0" * 128, "g" * 128),
                ("--qcow2-size", "0", "-1")):
            with self.subTest(flag=flag):
                self.assert_cli_error((flag, valid), "{} requires --qcow2.".format(flag))
                self.assert_cli_error((flag,), "{} requires a value.".format(flag))
                message = ("{} requires a non-negative integer (bytes), got: -1".format(flag)
                           if flag == "--qcow2-size" else
                           "{} requires exactly {} hex characters.".format(flag, len(valid)))
                self.assert_cli_error((flag, malformed), message)
        self.assert_cli_error(
            ("--qcow2", str(self.root / "missing.qcow2"), "--qcow2-size", "0"),
            "Specified qcow2 file not found or not a regular file: {}".format(self.root / "missing.qcow2"),
        )

    def test_checksum_mismatches_report_expected_and_actual(self):
        image = self.image.read_bytes()
        cases = [
            ("--qcow2-size", "0", "{} bytes".format(len(image)), " bytes"),
            ("--qcow2-sha256", "0" * 64, hashlib.sha256(image).hexdigest(), ""),
            ("--qcow2-sha512", "0" * 128, hashlib.sha512(image).hexdigest(), ""),
        ]
        for flag, expected, actual, units in cases:
            with self.subTest(flag=flag):
                self.assert_cli_error(
                    ("--qcow2", str(self.image), flag, expected),
                    "{} mismatch: expected {}{}, actual {}.".format(flag, expected, units, actual),
                )

    def test_verifies_size_and_both_case_insensitive_hashes_in_one_pass(self):
        image = self.image.read_bytes()
        with mock.patch.object(AV, "open", wraps=open, create=True) as opened:
            self.dry_run("--qcow2-size", str(len(image)),
                         "--qcow2-sha256", hashlib.sha256(image).hexdigest().upper(),
                         "--qcow2-sha512", hashlib.sha512(image).hexdigest().upper())
        image_opens = [call for call in opened.call_args_list if call[0][0] == str(self.image)]
        self.assertEqual(image_opens, [mock.call(str(self.image), "rb")])

    def test_require_accel_rejects_tcg_only_architectures_before_host_checks(self):
        for arch in ("riscv64", "sparc64", "armv7", "loongarch64", "powerpc", "alpha"):
            with self.subTest(arch=arch):
                self.assert_cli_error(
                    ("--require-accel", "--arch", arch),
                    "--require-accel: host arch x86_64, guest arch {0}: no hardware "
                    "accelerator for {0} guests on a x86_64 host. QEMU was not started.".format(arch),
                )

    def test_require_accel_rejects_cross_arch_and_unusable_kvm(self):
        for args, reason, present in (
                (("--arch", "aarch64"), "no hardware accelerator for aarch64 guests", False),
                ((), "/dev/kvm is unavailable", False),
                ((), "/dev/kvm exists but is not writable", True)):
            with self.subTest(reason=reason):
                self.kvm_exists = present
                code, _, stderr = self.invoke("--dry-run", "--qcow2", str(self.image),
                                              "--require-accel", *args)
                self.assertEqual(code, 1)
                self.assertIn(reason, stderr)
                self.assertIn("QEMU was not started.", stderr)
        self.launch.assert_not_called()

    def test_require_accel_accepts_usable_kvm(self):
        self.kvm_exists = self.kvm_writable = True
        argv = self.dry_run("--require-accel")
        self.assertIn("accel=kvm", self.options(argv, "-machine")[0])

    def test_netbsd_amx_mask_reaches_kvm_cpu(self):
        # Pre-9.5/10.2 NetBSD gets -amx-tile on the KVM -cpu host string
        # (netbsd_amx_mask(); the helper itself: test_netbsd_amx_mask.py).
        self.kvm_exists = self.kvm_writable = True
        self.patch(AV, "host_nested_amd_with_avx512", mock.Mock(return_value=False))
        host = "host,kvm=on,l3-cache=on,+hypervisor,migratable=no,+invtsc"
        cases = [
            (("--release", "10.1"), (11, 0), host + ",-amx-tile,pmu=off"),
            (("--release", "9.0"), (7, 0), host + ",-amx-tile,pmu=off"),
            (("--release", "10.2"), (11, 0), host + ",pmu=off"),
            (("--release", "10.1"), (6, 2), host + ",pmu=off"),
            (("--release", "10.1"), None, host + ",pmu=off"),
            (("--release", "10.1", "--cpu-type", "qemu64"), (11, 0), "qemu64,pmu=off"),
        ]
        for args, qver, cpu in cases:
            with self.subTest(args=args, qver=qver):
                AV.qemu_version.return_value = qver
                argv = self.dry_run("--require-accel", *args, os_name="netbsd")
                self.assertEqual(self.options(argv, "-cpu"), [cpu])
        AV.qemu_version.return_value = (11, 0)
        argv = self.dry_run("--tcg", "--release", "10.1", os_name="netbsd")
        self.assertNotIn("amx", self.options(argv, "-cpu")[0])

    def test_default_dry_run_keeps_legacy_listeners(self):
        argv = self.dry_run()
        self.assertEqual(argv[0], self.qemu_bin)
        self.assertEqual(self.options(argv, "-serial"), ["chardev:serial0"])
        self.assertEqual(self.options(argv, "-chardev"), [
            "socket,id=serial0,host=127.0.0.1,port=7000,server=on,wait=off,logfile={}"
            .format(self.data_dir / "alpine" / "alpine-custom.serial.log")
        ])
        self.assertEqual(self.options(argv, "-monitor"), ["tcp:127.0.0.1:4444,server,nowait,nodelay"])
        self.assertEqual(self.options(argv, "-display"), ["vnc=127.0.0.1:0"])
        forwards = [part for part in self.options(argv, "-netdev")[0].split(",")
                    if part.startswith("hostfwd=")]
        self.assertEqual(forwards, ["hostfwd=tcp:127.0.0.1:10022-:22",
                                    "hostfwd=tcp:192.168.1.25:10022-:22"])
        self.assertFalse(self.data_dir.exists())

    def test_headless_dry_run_uses_only_explicit_loopback_forward(self):
        status = self.root / "untouched.json"
        monitor = self.root / "hmp,monitor.sock"
        qmp = self.root / "qmp,monitor.sock"
        status.write_bytes(b"keep existing status")
        argv = self.dry_run("--loopback-only", "--ssh-port", "off", "--serial", "off",
                           "--vnc", "off", "--mon", "unix:" + str(monitor),
                           "--qmp", str(qmp), "--status-file", str(status), "-p", "8080:80")
        self.assertEqual(self.options(argv, "-monitor"), [
            "unix:{},server=on,wait=off".format(str(monitor).replace(",", ",,"))
        ])
        self.assertEqual(self.options(argv, "-qmp"), [
            "unix:{},server=on,wait=off".format(str(qmp).replace(",", ",,"))
        ])
        self.assertEqual(self.options(argv, "-chardev"), [
            "file,id=serial0,path={}".format(self.data_dir / "alpine" / "alpine-custom.serial.log")
        ])
        self.assertEqual(self.options(argv, "-display"), ["none"])
        self.assertEqual(self.options(argv, "-vnc"), [])
        forwards = [part for part in self.options(argv, "-netdev")[0].split(",")
                    if part.startswith("hostfwd=")]
        self.assertEqual(forwards, ["hostfwd=tcp:127.0.0.1:8080-:80"])
        self.private_ips.assert_not_called()
        self.free_port.assert_not_called()
        self.popen.assert_not_called()
        self.assertFalse(self.data_dir.exists())
        self.assertFalse(monitor.exists())
        self.assertFalse(qmp.exists())
        self.assertEqual(status.read_bytes(), b"keep existing status")

    def test_dry_run_preserves_existing_serial_and_firmware_vars(self):
        output = self.data_dir / "alpine"
        output.mkdir(parents=True)
        serial_log = output / "alpine-custom.serial.log"
        vars_file = output / "alpine-custom-OVMF_VARS.fd"
        serial_log.write_bytes(b"previous boot")
        vars_file.write_bytes(b"previous EFI variables")
        self.dry_run("--snapshot", "--firmware", str(self.firmware), "--vnc", "off")
        self.assertEqual(serial_log.read_bytes(), b"previous boot")
        self.assertEqual(vars_file.read_bytes(), b"previous EFI variables")
        self.assertEqual(set(output.iterdir()), {serial_log, vars_file})

    def test_dry_run_can_use_extracted_cache_without_copying(self):
        cache = self.root / "cache"
        image = cache / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"
        image.parent.mkdir(parents=True)
        image.write_bytes(b"cached image")
        argv = self.dry_run("--cache-dir", str(cache), "--release", "3.24",
                           "--vnc", "off", local=False)
        self.assertIn("file={},format=qcow2,".format(image), self.options(argv, "-drive")[0])
        self.assertFalse(self.data_dir.exists())

    def test_monitor_off_disables_qemu_default(self):
        argv = self.dry_run("--mon", "OFF", "--console")
        self.assertEqual(self.options(argv, "-monitor"), ["none"])
        self.assertEqual(self.options(argv, "-serial"), ["stdio"])

    def test_seed_uses_read_only_raw_disk_on_each_transport(self):
        cases = [
            ("alpine", (), "if=virtio,readonly=on", None),
            ("alpine", ("--disktype", "ide"), "if=ide,index=1,media=cdrom,readonly=on", None),
            ("alpine", ("--disktype", "scsi"), "if=scsi,media=cdrom,readonly=on", None),
            ("alpine", ("--disktype", "sata"), "if=none,id=seed0,readonly=on,media=cdrom",
             "ide-cd,bus=ahci0.1,drive=seed0"),
            ("alpine", ("--disktype", "nvme"), "if=none,id=seed0,readonly=on",
             "nvme,drive=seed0,serial=anyvm-seed0"),
            ("alpine", ("--firmware", str(self.firmware)), "if=none,id=seed0,readonly=on",
             "virtio-blk-pci,drive=seed0"),
            ("netbsd", ("--arch", "sparc64"), "if=ide,index=1,media=cdrom,readonly=on", None),
        ]
        for os_name, args, drive, device in cases:
            with self.subTest(args=args, os_name=os_name):
                argv = self.dry_run("--seed", str(self.seed), "--vnc", "off", *args, os_name=os_name)
                self.assert_seed(argv, drive, device)
        self.assertFalse(self.data_dir.exists())

    def assert_seed(self, argv, drive, device):
        seed_drive = "file={},format=raw,{}".format(str(self.seed).replace(",", ",,"), drive)
        self.assertIn(seed_drive, self.options(argv, "-drive"))
        seed_index = argv.index(seed_drive)
        root_index = next(index for index, arg in enumerate(argv) if ",format=qcow2," in arg)
        self.assertGreater(seed_index, root_index)
        if device:
            self.assertEqual(argv[seed_index + 1:seed_index + 3], ["-device", device])
        self.assertNotIn("bootindex", seed_drive)

    def release_image(self, os_name, release, profile=None):
        directory = self.data_dir / os_name / "v2.9.0"
        directory.mkdir(parents=True, exist_ok=True)
        name = "{}-{}".format(os_name, release)
        (directory / (name + ".qcow2")).write_bytes(b"local release")
        if profile:
            content = dict(profile, anyvm_profile_version=1)
            (directory / (name + ".profile.json")).write_text(json.dumps(content), encoding="ascii")
        return directory, name

    def test_microvm_and_netbsd_riscv64_use_mmio_seed(self):
        directory, _ = self.release_image("netbsd", "11.0-microvm", {
            "machine_type": "microvm", "machine_opts": "acpi=off",
            "kernel_asset": "test-kernel", "kernel_append": "root=ld0a",
        })
        (directory / "test-kernel").write_bytes(b"local kernel")
        argv = self.dry_run("--release", "11.0-microvm", "--seed", str(self.seed),
                           "--serial", "off", os_name="netbsd", local=False)
        self.assert_seed(argv, "if=none,id=seed0,readonly=on", "virtio-blk-device,drive=seed0")
        self.assertEqual(self.options(argv, "-display"), ["none"])
        firmware = self.root / "share" / "edk2" / "riscv" / "RISCV_VIRT_CODE.fd"
        firmware.parent.mkdir(parents=True)
        firmware.write_bytes(b"local riscv code")
        argv = self.dry_run("--arch", "riscv64", "--seed", str(self.seed), "--vnc", "off",
                           os_name="netbsd")
        self.assert_seed(argv, "if=none,id=seed0,readonly=on", "virtio-blk-device,drive=seed0")

    # The profiles netbsd-builder writes for its 11.1 macppc and alpha images.
    PPC_PROFILE = {"machine_type": "mac99", "cpu_cap": 1, "mem_cap_mb": 256,
                   "bios_asset": "openbios-ppc", "prom_env": ["boot-device=hd:3,\\NETBSD."]}
    ALPHA_PROFILE = {"machine_type": "clipper", "cpu_cap": 1, "disk_if": "scsi",
                     "net_card": "e1000", "kernel_asset": "netbsd-11.1-alpha-kernel",
                     "kernel_append": "root=/dev/sd0a"}
    PPC_BIOS_URL = "https://github.com/anyvm-org/netbsd-builder/releases/download/v2.9.0/openbios-ppc"

    def netbsd_image(self, arch, **changes):
        profile = dict(self.PPC_PROFILE if arch == "powerpc" else self.ALPHA_PROFILE)
        for key, value in changes.items():
            if value is None:
                profile.pop(key, None)
            else:
                profile[key] = value
        directory, _ = self.release_image("netbsd", "11.1-" + arch, profile)
        return directory

    def test_netbsd_powerpc_and_alpha_launch_options(self):
        for arch, asset, cpu, mem in (("powerpc", "openbios-ppc", "G4", "256"),
                                      ("alpha", "netbsd-11.1-alpha-kernel", "ev67", "1024")):
            with self.subTest(arch=arch):
                directory = self.netbsd_image(arch)
                (directory / asset).write_bytes(b"boot asset")
                argv = self.dry_run("--builder", "2.9.0", "--release", "11.1", "--arch", arch,
                                    "--cpu", "4", "--mem", "1024", "--cpu-type", cpu,
                                    "--seed", str(self.seed), "--vnc", "off",
                                    os_name="netbsd", local=False)
                machine = "mac99" if arch == "powerpc" else "clipper"
                self.assertEqual(self.options(argv, "-machine"), [machine + ",graphics=off"])
                self.assertEqual(self.options(argv, "-smp"), ["1"])
                self.assertEqual(self.options(argv, "-m"), [mem])
                self.assertEqual(self.options(argv, "-cpu"), [cpu])
                qcow = directory / "netbsd-11.1-{}.qcow2".format(arch)
                if arch == "powerpc":
                    root_drive = "file={},format=qcow2,if=ide,index=0".format(qcow)
                    self.assertEqual(self.options(argv, "-drive")[0], root_drive)
                else:
                    root_drive = "file={},format=qcow2,if=none,id=disk0".format(qcow)
                    # sd0 on an mptsas1068, added before the NIC as build.py
                    # adds it, so the image runs on its install PCI slots.
                    disk = ["-device", "mptsas1068,id=scsi0", "-drive", root_drive,
                            "-device", "scsi-hd,drive=disk0,bus=scsi0.0"]
                    start = argv.index("mptsas1068,id=scsi0") - 1
                    self.assertEqual(argv[start:start + len(disk)], disk)
                    self.assertLess(start, argv.index("e1000,netdev=net0"))
                    self.assertFalse([arg for arg in argv if "if=ide,index=0" in arg])
                self.assert_seed(argv, "if=ide,index=1,media=cdrom,readonly=on", None)
                self.assertFalse([arg for arg in argv if "rng" in arg or "usb" in arg or "audio" in arg])
                if arch == "powerpc":
                    self.assertEqual(self.options(argv, "-bios"), [str(directory / asset)])
                    self.assertEqual(self.options(argv, "-prom-env"), ["boot-device=hd:3,\\NETBSD."])
                    self.assertEqual(self.options(argv, "-kernel"), [])
                else:
                    self.assertEqual(self.options(argv, "-kernel"), [str(directory / asset)])
                    self.assertEqual(self.options(argv, "-append"), ["root=/dev/sd0a"])
                    self.assertEqual(self.options(argv, "-bios"), [])
                argv = self.dry_run("--builder", "2.9.0", "--release", "11.1", "--arch", arch,
                                    "--vnc", "off", os_name="netbsd", local=False)
                self.assertEqual(self.options(argv, "-cpu"), [])
                self.assertEqual(self.options(argv, "-drive"), [root_drive])

    def test_netbsd_powerpc_dry_run_takes_the_asset_from_the_cache(self):
        self.netbsd_image("powerpc")
        cached = self.root / "cache" / "netbsd" / "v2.9.0" / "openbios-ppc"
        cached.parent.mkdir(parents=True)
        cached.write_bytes(b"cached firmware")
        argv = self.dry_run("--builder", "2.9.0", "--release", "11.1", "--arch", "powerpc",
                            "--cache-dir", str(self.root / "cache"), "--vnc", "off",
                            os_name="netbsd", local=False)
        self.assertEqual(self.options(argv, "-bios"), [str(cached)])
        cached.unlink()
        code, _, stderr = self.invoke("--dry-run", "--builder", "2.9.0", "--release", "11.1",
                                      "--arch", "powerpc", "--vnc", "off", os_name="netbsd")
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "Error: --dry-run needs the local launch asset {}.\n".format(
            self.data_dir / "netbsd" / "v2.9.0" / "openbios-ppc"))

    def test_netbsd_powerpc_and_alpha_reject_malformed_profiles(self):
        bad_name = ("Guest profile names {!r} as {} -- not a release asset name; the builder "
                    "release is malformed, re-check netbsd-11.1-{}.profile.json")
        firmware, kernel = "the firmware the image boots on", "the kernel the image boots"
        bad_prom = ("Guest profile prom_env must be a list of name=value strings -- the builder "
                    "release is malformed; re-check netbsd-11.1-powerpc.profile.json")
        bad_append = ("Guest profile names kernel_asset netbsd-11.1-alpha-kernel but no "
                      "kernel_append -- the builder release is malformed; re-check "
                      "netbsd-11.1-alpha.profile.json")
        cases = []
        for name in ("sub/openbios-ppc", "sub\\openbios-ppc", "..", ".hidden", "D:firmware.bin",
                     "openbios-ppc?download=1", "openbios-ppc#copy", ["openbios-ppc"]):
            cases.append(("powerpc", {"bios_asset": name},
                          bad_name.format(name, firmware, "powerpc")))
        cases.append(("alpha", {"kernel_asset": "../netbsd-kernel"},
                      bad_name.format("../netbsd-kernel", kernel, "alpha")))
        for prom_env in ("boot-device=hd:3", {}, ["=bad"], ["boot-device"], [3]):
            cases.append(("powerpc", {"prom_env": prom_env}, bad_prom))
        for append in (["root=/dev/sd0a"], "   ", None):
            cases.append(("alpha", {"kernel_append": append}, bad_append))
        cases.append(("alpha", {"kernel_asset": None},
                      "netbsd-11.1-alpha needs its kernel asset (profile kernel_asset): QEMU "
                      "clipper has no firmware that boots from the disk."))
        for arch, changes, expected in cases:
            with self.subTest(arch=arch, changes=changes):
                directory = self.netbsd_image(arch, **changes)
                (directory / "openbios-ppc").write_bytes(b"firmware")
                (directory / "netbsd-11.1-alpha-kernel").write_bytes(b"kernel")
                code, _, stderr = self.invoke("--dry-run", "--builder", "2.9.0", "--release", "11.1",
                                              "--arch", arch, "--vnc", "off", os_name="netbsd")
                self.assertEqual((code, stderr), (1, "Error: {}\n".format(expected)))
        self.launch.assert_not_called()

    def test_netbsd_powerpc_without_prom_env_or_bios_asset(self):
        directory = self.netbsd_image("powerpc", prom_env=None, bios_asset=None)
        argv = self.dry_run("--builder", "2.9.0", "--release", "11.1", "--arch", "powerpc",
                            "--vnc", "off", os_name="netbsd", local=False)
        self.assertEqual(self.options(argv, "-prom-env"), [])
        self.assertEqual(self.options(argv, "-bios"), [])
        self.assertFalse((directory / "openbios-ppc").exists())

    def test_powerpc_and_alpha_profile_fields_are_ignored_on_other_arches(self):
        self.release_image("netbsd", "11.1", {
            "bios_asset": ["bad"], "kernel_asset": ["bad"], "kernel_append": [],
            "prom_env": "bad"})
        argv = self.dry_run("--builder", "2.9.0", "--release", "11.1", "--vnc", "off",
                            os_name="netbsd", local=False)
        for option in ("-bios", "-kernel", "-append", "-prom-env"):
            self.assertEqual(self.options(argv, option), [], option)

    def run_to_launch(self, arch, *args):
        """Run a real (not --dry-run) start up to launch_qemu() and return
        (exit code, stderr, the argv QEMU would have been started with)."""
        launched = []

        def stop_at_launch(command, *rest, **kwargs):
            launched.append(command)
            raise OSError("stopped at launch")

        self.launch.side_effect = stop_at_launch
        code, _, stderr = self.invoke("--builder", "2.9.0", "--release", "11.1", "--arch", arch,
                                      "--ssh-port", "off", "--vnc", "off", *args, os_name="netbsd")
        return code, stderr, launched[0] if launched else None

    @staticmethod
    def leftovers(*directories):
        return [name for directory in directories if directory.exists()
                for name in os.listdir(directory) if ".part" in name]

    IMAGE = "alpine-3.24.qcow2.zst"
    KEYS = ("alpine-3.24-host.id_rsa", "alpine-3.24-id_rsa.pub")
    PROFILE = "alpine-3.24.profile.json"

    @contextlib.contextmanager
    def downloads_end(self):
        """A run that stops early does not wait for its download threads. Wait
        here, while they still find the mocks and the temporary directory."""
        before = threading.enumerate()
        try:
            yield
        finally:
            for thread in threading.enumerate():
                if thread not in before:
                    thread.join(5)

    def first_start(self, *args, fail=(), together=(), profile=True, held=None):
        """Start a release whose files are not all on disk, up to launch_qemu().
        Each file named in `together` arrives only when all of these have been
        asked for, the small ones not before the event `held`, if given.
        `profile` is False for a release without one, or more of its content.
        Return (stderr, [(file, with progress), ...])."""
        asked = []
        all_asked = threading.Barrier(len(together) or 1)

        def download(url, dest, debug=False, progress=True):
            name = url.rsplit("/", 1)[1]
            asked.append((name, progress))
            if name in together:
                all_asked.wait(5)
            if name != self.IMAGE:  # still on its way when the image is there
                (held or threading.Event()).wait(5 if held else 0.1)
            if name in fail:
                return False
            content = name
            if name == self.PROFILE:
                content = {"anyvm_profile_version": 1, "net_card": "virtio-net-pci"}
                content.update(profile if isinstance(profile, dict) else {})
            Path(dest).write_text(json.dumps(content), encoding="ascii")
            return True

        def unpack(command, **_):
            if "-o" in command:
                Path(command[command.index("-o") + 1]).write_bytes(b"image")
            return 0

        self.patch(AV, "download_file", mock.Mock(side_effect=download))
        self.patch(AV, "download_optional_parts", mock.Mock(return_value=True))
        self.patch(AV, "unzstd_url", mock.Mock(return_value=False))
        self.patch(AV, "check_url_exists", mock.Mock(side_effect=lambda url, *_: profile or ".qcow2" in url))
        self.patch(AV, "private_key_too_open", mock.Mock(return_value=None))
        self.patch(AV.subprocess, "call", unpack)
        self.launch.reset_mock()
        self.launch.side_effect = OSError("stopped at launch")
        code, _, stderr = self.invoke("--builder", "2.9.0", "--release", "3.24", "--vnc", "off", *args)
        self.assertEqual(code == 0, stderr == "")
        return stderr, sorted(asked)

    def test_download_only(self):
        cached = ("--snapshot", "--cache-dir", str(self.root / "cache"))
        for args, image_dir in (((), self.data_dir), (cached, self.root / "cache")):
            with self.subTest(args=args):
                self.find_qemu.return_value = None
                with mock.patch.object(AV.shutil, "which", lambda name: name if name == "zstd" else None):
                    stderr, asked = self.first_start("--download-only", *args)
                self.assertEqual(stderr, "")
                self.assertEqual(len(asked), 4)
                self.launch.assert_not_called()
                self.assertTrue((image_dir / "alpine" / "v2.9.0" / "alpine-3.24.qcow2").exists())
                self.assertEqual(self.leftovers(*(top / "alpine" / "v2.9.0" for top in (self.data_dir, image_dir))), [])
                # The start after it downloads nothing any more.
                self.find_qemu.return_value = self.qemu_bin
                self.assertEqual(self.first_start(*args)[1], [])
                self.launch.assert_called_once()
                self.data_dir = self.root / "data2"

    def test_download_only_fails_like_a_start(self):
        for index, (name, expected, args) in enumerate((
                (self.IMAGE, "Failed to download image", ()),
                (self.KEYS[0], "Could not download " + self.KEYS[0], ()),
                (self.KEYS[1], "Could not download the guest's " + self.KEYS[1], ("--accept-vm-ssh",)),
                (self.KEYS[1], "Could not download the guest's " + self.KEYS[1], ("--sync", "sshfs")))):
            self.data_dir = self.root / "data{}".format(index)
            with self.subTest(name, args=args), self.downloads_end():
                self.assertIn(expected, self.first_start("--download-only", *args, fail=(name,))[0])
        for flag in (("--dry-run",), ("--attach",), ("--qcow2", str(self.image)),
                     ("--status-file", str(self.status_path))):
            self.assert_cli_error(("--download-only",) + flag,
                                  "--download-only conflicts with {}.".format(flag[0]))
        self.assert_cli_error(("--download-only", "--", "false"), "--download-only conflicts with -- <cmd>.")

    def test_download_only_gets_the_firmware(self):
        for args, expected in ((("--download-only",), 1), ((), 0)):
            stderr, asked = self.first_start("--firmware", "https://host/CODE.fd", *args)
            self.assertEqual(sum(name == "CODE.fd" for name, _ in asked), expected)
            self.assertEqual((stderr == "", self.launch.called), (bool(args), not args))

    def test_download_only_gets_the_kernel_of_the_guest(self):
        kernel = "alpine-3.24-kernel"
        profile = {"machine_type": "microvm", "kernel_asset": kernel, "kernel_append": "root=ld4a"}
        stderr, asked = self.first_start("--download-only", profile=profile, fail=(kernel,))
        self.assertIn("Could not download " + kernel, stderr)
        stderr, asked = self.first_start("--download-only", profile=profile)
        self.assertEqual((stderr, [name for name, _ in asked]), ("", [kernel]))

    def test_no_parallel_port_on_a_pc(self):
        for arch, expected in (("x86_64", ["none"]), ("i386", ["none"]), ("aarch64", [])):
            with self.subTest(arch):
                self.assertEqual(self.options(self.dry_run("--arch", arch, "--firmware", str(self.firmware)),
                                              "-parallel"), expected)

    def test_small_files_download_beside_the_image(self):
        small = self.KEYS + (self.PROFILE,)
        expected = sorted([(name, False) for name in small] + [(self.IMAGE, True)])
        for args in ((), ("--cache-dir", str(self.root / "cache"))):
            with self.subTest(args=args):
                self.data_dir = self.root / "data{}".format(len(args))
                directory = self.data_dir / "alpine" / "v2.9.0"
                _, asked = self.first_start(*args, together=small + (self.IMAGE,))
                self.assertEqual(asked, expected)
                self.assertEqual([name for name in small if not (directory / name).exists()], [])
                if args:
                    cached = os.listdir(self.root / "cache" / "alpine" / "v2.9.0")
                    self.assertEqual(sorted(cached), sorted(self.KEYS + ("alpine-3.24.qcow2",)))
                self.launch.assert_called_once()

    def test_only_missing_small_files_are_downloaded(self):
        cache = self.root / "cache" / "alpine" / "v2.9.0"
        cache.mkdir(parents=True)
        cached = ("--cache-dir", str(self.root / "cache"))
        for args, there, in_cache, missing in (
                ((), (), (), self.KEYS + (self.PROFILE,)),
                ((), self.KEYS, (), (self.PROFILE,)),
                ((), self.KEYS[:1] + (self.PROFILE,), (), self.KEYS[1:]),
                (("--ssh-port", "off"), (), (), (self.PROFILE,)),
                (cached, self.KEYS + (self.PROFILE,), (), ()),
                (cached, (self.PROFILE,), self.KEYS, ()),
                (cached, (), self.KEYS[:1], self.KEYS[1:] + (self.PROFILE,))):
            with self.subTest(args=args, there=there, in_cache=in_cache):
                self.data_dir = Path(tempfile.mkdtemp(dir=self.root))
                directory, _ = self.release_image("alpine", "3.24")
                for name in self.KEYS:
                    (cache / name).unlink(missing_ok=True)
                for where, names in ((directory, there), (cache, in_cache)):
                    for name in names:
                        (where / name).write_text('{"anyvm_profile_version": 1}', encoding="ascii")
                _, asked = self.first_start(*args, together=missing)
                self.assertEqual(asked, sorted((name, False) for name in missing))
                wanted = (self.PROFILE,) if "off" in args else self.KEYS + (self.PROFILE,)
                self.assertEqual(sorted(os.listdir(directory)), sorted(wanted + ("alpine-3.24.qcow2",)))
                self.launch.assert_called_once()

    def test_key_that_cannot_be_downloaded_stops_the_run(self):
        for cached in (False, True):
            for key, more in ((self.KEYS[0], ()), (self.KEYS[1], ("--accept-vm-ssh",))):
                with self.subTest(cached=cached, key=key), mock.patch.object(AV, "log") as log:
                    args = ("--cache-dir", tempfile.mkdtemp(dir=self.root)) if cached else ()
                    self.data_dir = Path(tempfile.mkdtemp(dir=self.root))
                    self.release_image("alpine", "3.24")
                    stderr, asked = self.first_start(*args, *more, fail=(key,))
                    self.assertEqual([name for name, _ in asked].count(key), 1)
                    self.assertIn(key, stderr)
                    self.assertIn("Could not download", stderr)
                    self.assertNotIn("Could not save", str(log.call_args_list))
                    self.launch.assert_not_called()

    def test_key_that_is_not_needed_may_be_missing(self):
        for fail, profile in ((self.KEYS[1:], True), (self.KEYS, {"transport": "telnet"})):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory(dir=self.root) as data:
                _, asked = self.first_start("--data-dir", data, fail=fail, profile=profile)
                self.assertEqual(len(asked), 4)
                self.launch.assert_called_once()

    def test_key_of_a_faster_run_is_not_copied_again(self):
        directory, _ = self.release_image("alpine", "3.24")
        cache = self.root / "cache" / "alpine" / "v2.9.0"
        cache.mkdir(parents=True)
        for name in self.KEYS:
            (cache / name).write_text("cached", encoding="ascii")
        fetch_together = AV.fetch_together

        def fetch(*args):
            finish = fetch_together(*args)
            for name in self.KEYS:
                (directory / name).write_text("theirs", encoding="ascii")
            return finish

        with mock.patch.object(AV, "fetch_together", fetch), \
                mock.patch.object(AV, "copy_complete", self.forbidden("copy_complete")):
            self.first_start("--cache-dir", str(self.root / "cache"))
        self.launch.assert_called_once()
        for name in self.KEYS:
            self.assertEqual((directory / name).read_text(encoding="ascii"), "theirs")

    def test_cached_key_that_cannot_be_copied_is_missing(self):
        copy_complete = AV.copy_complete
        for number, name in enumerate(self.KEYS):
            with self.subTest(name=name), mock.patch.object(AV, "log") as log:
                self.data_dir = self.root / "data{}".format(number)
                path = self.release_image("alpine", "3.24")[0] / name

                def copy(src, dst):
                    if dst == str(path):
                        raise PermissionError("in use")
                    copy_complete(src, dst)

                with mock.patch.object(AV, "copy_complete", copy):
                    stderr, _ = self.first_start("--cache-dir", str(self.root / "cache"))
                self.assertIn(mock.call("Could not save {}: in use".format(path)), log.call_args_list)
                self.assertEqual(self.launch.called, name != self.KEYS[0])
                self.assertEqual("Could not download " + name in stderr, name == self.KEYS[0])

    def test_debug_output_of_the_small_files(self):
        with mock.patch.object(AV, "debuglog") as debuglog:
            self.first_start("--debug", "--cache-dir", str(self.root / "cache"), profile=False)
        lines = "\n".join(call[0][1] for call in debuglog.call_args_list if call[0][0])
        for name in self.KEYS:
            self.assertIn("Copying {} from cache to: ".format(name), lines)
        self.assertIn("No guest profile from https://", lines)
        self.assertEqual([call[0][1] for call in AV.check_url_exists.call_args_list
                          if self.PROFILE in call[0][0]], [True])
        self.assertEqual([call[0][2] for call in AV.download_file.call_args_list], [True] * 3)

    def test_failed_image_does_not_wait_for_the_small_files(self):
        held = threading.Event()
        small = self.KEYS + (self.PROFILE,)
        with self.downloads_end():
            start = AV.time.monotonic()
            stderr, asked = self.first_start(together=small + (self.IMAGE,), fail=(self.IMAGE,), held=held)
            self.assertLess(AV.time.monotonic() - start, 4)
            self.assertEqual(os.listdir(self.data_dir / "alpine" / "v2.9.0"), [])
            held.set()
        self.assertIn("Failed to download image", stderr)
        self.assertEqual(len(asked), 4)

    def test_downloaded_files_are_ready_for_the_launch(self):
        self.first_start()
        self.assertIn("virtio-net-pci,netdev=net0", self.launch.call_args[0][0])
        if os.name != "nt":
            key = self.data_dir / "alpine" / "v2.9.0" / self.KEYS[0]
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_interrupted_copy_of_a_cached_key_is_not_used(self):
        directory, _ = self.release_image("alpine", "3.24")
        cache = self.root / "cache" / "alpine" / "v2.9.0"
        cache.mkdir(parents=True)
        for name in self.KEYS:
            (cache / name).write_bytes(b"cached " + name.encode("ascii"))

        def interrupted(source, dest):
            Path(dest).write_bytes(b"c")
            raise KeyboardInterrupt()

        args = ("--cache-dir", str(self.root / "cache"))
        with mock.patch.object(AV.shutil, "copy2", interrupted), self.assertRaises(KeyboardInterrupt):
            self.first_start(*args)
        self.assertEqual([name for name in self.KEYS if (directory / name).exists()], [])
        self.first_start(*args)
        for name in self.KEYS:
            self.assertEqual((directory / name).read_bytes(), b"cached " + name.encode("ascii"))

    def test_release_without_a_profile_is_asked_once(self):
        self.release_image("alpine", "3.24")
        _, asked = self.first_start(profile=False)
        self.assertEqual(asked, [(name, False) for name in self.KEYS])
        AV.check_url_exists.assert_called_once()
        self.launch.assert_called_once()

    def fake_download(self, url_expected, content, result=True):
        def download(url, dest, debug=False):
            self.assertEqual(url, url_expected)
            if content is not None:
                Path(dest).write_bytes(content)
            return result
        return download

    def test_netbsd_profile_asset_download_outcomes(self):
        could_not = ("Error: Could not download openbios-ppc from anyvm-org/netbsd-builder v2.9.0 "
                     "(the firmware the image boots on).\n")
        for content, result, published in ((b"OPENBIOS", True, True), (b"O", False, False),
                                           (b"", True, False), (None, True, False)):
            with self.subTest(content=content, result=result):
                directory = self.netbsd_image("powerpc")
                asset = directory / "openbios-ppc"
                if asset.exists():
                    asset.unlink()
                self.patch(AV, "download_file", self.fake_download(self.PPC_BIOS_URL, content, result))
                code, stderr, argv = self.run_to_launch("powerpc")
                self.assertEqual(code, 1)
                self.assertEqual(self.leftovers(directory), [])
                if published:
                    self.assertEqual(stderr, "Error: Failed to start QEMU: stopped at launch\n")
                    self.assertEqual(asset.read_bytes(), b"OPENBIOS")
                    self.assertEqual(self.options(argv, "-bios"), [str(asset)])
                else:
                    self.assertEqual(stderr, could_not)
                    self.assertFalse(asset.exists())

    def test_netbsd_alpha_kernel_is_downloaded_and_booted(self):
        directory = self.netbsd_image("alpha")
        kernel = directory / "netbsd-11.1-alpha-kernel"
        self.patch(AV, "download_file", self.fake_download(
            "https://github.com/anyvm-org/netbsd-builder/releases/download/v2.9.0/"
            "netbsd-11.1-alpha-kernel", b"KERNEL"))
        code, stderr, argv = self.run_to_launch("alpha")
        self.assertEqual((code, stderr), (1, "Error: Failed to start QEMU: stopped at launch\n"))
        self.assertEqual(kernel.read_bytes(), b"KERNEL")
        self.assertEqual(self.options(argv, "-kernel"), [str(kernel)])
        self.assertEqual(self.options(argv, "-append"), ["root=/dev/sd0a"])
        self.assertEqual(self.leftovers(directory), [])

    def test_netbsd_profile_asset_through_the_cache(self):
        cache = self.root / "cache"
        cache_dir = cache / "netbsd" / "v2.9.0"
        could_not = ("Error: Could not download openbios-ppc from anyvm-org/netbsd-builder v2.9.0 "
                     "(the firmware the image boots on).\n")
        real_copy2 = AV.shutil.copy2

        def copy_cut_short(source, dest):
            Path(dest).write_bytes(b"O")
            raise OSError("copy cut short")

        def replace_denied(source, dest):
            raise PermissionError("rename denied")

        # (cached before the run, download, copy2, os.replace, expected data file)
        cases = (
            (None, self.fake_download(self.PPC_BIOS_URL, b"OPENBIOS"), real_copy2, None, b"OPENBIOS"),
            (b"CACHED", self.forbidden("download_file"), real_copy2, None, b"CACHED"),
            (None, self.fake_download(self.PPC_BIOS_URL, b"O", False), real_copy2, None, None),
            (b"CACHED", self.forbidden("download_file"), copy_cut_short, None, None),
            (b"CACHED", self.forbidden("download_file"), real_copy2, replace_denied, None),
        )
        for index, (cached, download, copy2, replace, expected) in enumerate(cases):
            with self.subTest(case=index):
                directory = self.netbsd_image("powerpc")
                asset = directory / "openbios-ppc"
                cached_asset = cache_dir / "openbios-ppc"
                for path in (asset, cached_asset):
                    if path.exists():
                        path.unlink()
                if cached is not None:
                    cache_dir.mkdir(parents=True, exist_ok=True)
                    cached_asset.write_bytes(cached)
                with mock.patch.object(AV, "download_file", download), \
                        mock.patch.object(AV.shutil, "copy2", copy2), \
                        mock.patch.object(AV.os, "replace", replace or os.replace):
                    code, stderr, argv = self.run_to_launch("powerpc", "--cache-dir", str(cache))
                self.assertEqual(code, 1)
                self.assertEqual(self.leftovers(directory, cache_dir), [])
                if expected is None:
                    self.assertEqual(stderr, could_not)
                    self.assertFalse(asset.exists())
                else:
                    self.assertEqual(stderr, "Error: Failed to start QEMU: stopped at launch\n")
                    self.assertEqual(asset.read_bytes(), expected)
                    self.assertEqual(cached_asset.read_bytes(), expected)
                    self.assertEqual(self.options(argv, "-bios"), [str(asset)])
                if cached is not None:
                    self.assertEqual(cached_asset.read_bytes(), cached)

    def test_snapshot_keeps_the_saved_uefi_variables(self):
        for arch, name in (("x86_64", "OVMF_VARS"), ("aarch64", "QEMU_EFI_VARS"),
                           ("riscv64", "RISCV_VIRT_VARS")):
            with self.subTest(arch=arch):
                saved = self.data_dir / "alpine" / "alpine-custom-{}.fd".format(name)
                saved.parent.mkdir(parents=True, exist_ok=True)
                saved.write_bytes(b"boot entries")
                launched = []

                def stop_at_launch(command, *rest, **kwargs):
                    launched.append(command)
                    raise OSError("stopped at launch")

                self.launch.side_effect = stop_at_launch
                self.invoke("--qcow2", str(self.image), "--arch", arch, "--uefi",
                            "--firmware", str(self.firmware), "--snapshot",
                            "--ssh-port", "off", "--vnc", "off")
                self.assertEqual(len(launched), 1)
                drives = " ".join(self.options(launched[0], "-drive"))
                self.assertIn("alpine-custom-{}-snapshot.fd".format(name), drives)
                self.assertEqual(saved.read_bytes(), b"boot entries")

    def test_missing_guest_key_is_found_before_launch(self):
        for option in (("--accept-vm-ssh",), ("--sync", "sshfs")):
            with self.subTest(option=option):
                code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off", *option)
                self.assertEqual(code, 1)
                self.assertIn("Could not download the guest's id_rsa.pub", stderr)
                self.launch.assert_not_called()
                _, _, stderr = self.invoke("--dry-run", "--qcow2", str(self.image), "--vnc", "off", *option)
                self.assertNotIn("id_rsa.pub", stderr)
                # --console never sets ssh up, so it has no use for the key.
                with mock.patch.object(AV, "launch_qemu", side_effect=OSError("launched")), \
                        self.assertRaisesRegex(OSError, "launched"):
                    self.invoke("--qcow2", str(self.image), "--console", *option)

    def ssh_setup(self, *args, answer=None):
        """Run up to the first ssh to the guest; returns the home directory.
        With answer, that ssh returns it and the run goes on."""
        class Reached(Exception):
            pass

        first_ssh = {"side_effect": Reached()} if answer is None else {"return_value": answer}

        home = self.root / "my home"
        home.mkdir(exist_ok=True)
        data = self.root / "data dir"
        key = data / "alpine" / "v2.9.0" / "alpine-3.24-host.id_rsa"
        image = key.parent / "alpine-3.24.qcow2"
        key.parent.mkdir(parents=True, exist_ok=True)
        for path in (key, image, key.parent / "alpine-3.24-id_rsa.pub"):
            path.write_text("content of {}\n".format(path.name))
        self.launch.side_effect = None
        self.launch.return_value = mock.Mock(pid=4321, **{"poll.return_value": None})
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}), \
                mock.patch.object(AV.os, "getuid", mock.Mock(return_value=1000), create=True), \
                mock.patch.object(AV, "download_file", mock.Mock(return_value=False)), \
                mock.patch.object(AV, "check_url_exists", mock.Mock(return_value=True)), \
                mock.patch.object(AV, "call_with_timeout", mock.Mock(**first_ssh)), \
                mock.patch.object(AV.subprocess, "call", mock.Mock(
                    side_effect=Reached() if answer is None else None, return_value=0)), \
                mock.patch.object(AV.subprocess, "Popen", mock.Mock(side_effect=Reached())):
            with self.assertRaises(Reached):
                self.invoke("--builder", "2.9.0", "--release", "3.24", "--vnc", "off",
                            "--data-dir", str(data), "--ssh-port", "10022", *args)
        return home, key

    def test_default_dns_waits_and_sets_no_server(self):
        class AtSync(Exception):
            pass

        for name in ("omnios", "openindiana", "solaris", "tribblix", "alpine"):
            with self.subTest(os=name), \
                    mock.patch.object(AV, "run_guest_dns_script") as run, \
                    mock.patch.object(AV, "sync_vm_time", side_effect=AtSync):
                with self.assertRaises(AtSync):
                    self.ssh_setup("--os", name, "--qcow2", str(self.image), "--sync-time",
                                   answer=(0, False))
                self.assertEqual([c[0][1] for c in run.call_args_list],
                                 [] if name == "alpine" else [AV.SUNOS_DNS_WAIT])

    def test_guest_config_names_the_port_of_the_host(self):
        class Written(Exception):
            pass

        for args, detected, port in (((), "", 22), ((), "2200", 2200),
                                     (("--host-ssh-port", "2222"), "2200", 2222)):
            with self.subTest(args=args, detected=detected), \
                    mock.patch.object(AV, "write_guest_ssh_config", side_effect=Written()) as write, \
                    mock.patch.object(AV, "detect_host_ssh_port", return_value=detected), \
                    mock.patch.object(AV, "sync_vm_time"), \
                    mock.patch.object(AV.time, "sleep"), \
                    self.assertRaises(Written):
                self.ssh_setup("--accept-vm-ssh", *args, answer=(0, False))
            self.assertIn("\n  Port {}\n".format(port), write.call_args[0][1])

    def test_pull_after_the_guest_command_passes_the_excludes(self):
        class Pulled(Exception):
            pass

        with mock.patch.object(AV, "sync_tar"), \
                mock.patch.object(AV, "sync_tar_pull", side_effect=Pulled()) as pull, \
                mock.patch.object(AV, "sync_vm_time"), \
                mock.patch.object(AV.time, "sleep"), \
                self.assertRaises(Pulled):
            self.ssh_setup("--sync", "tar", "-v", str(self.root) + ":/work",
                           "--sync-exclude", "keep.txt", "--", "df", "-h", answer=(0, False))
        self.assertEqual(pull.call_args[1]["excludes"], ["keep.txt"])

    def test_ssh_files_written_for_the_vm(self):
        home, key = self.ssh_setup()
        ssh_dir = home / ".ssh"
        expected = "  IdentityFile {}\n".format(AV.ssh_config_path(str(key)))
        for name in ("alpine-3.24.conf", "10022.conf"):
            self.assertIn(expected, (ssh_dir / "config.d" / name).read_text())
        include = "\nHost *\n  Include config.d/*.conf\n"
        self.assertEqual((ssh_dir / "config").read_text(), include)

        # The Include earlier versions added: it belongs to "Host work".
        mine = "Host work\n  Port 7\n\nInclude config.d/*.conf\n"
        (ssh_dir / "config").write_text(mine)
        for _ in range(2):  # the second run finds what the first one added
            self.ssh_setup()
            self.assertEqual((ssh_dir / "config").read_text(), mine + include)
        self.assertFalse((ssh_dir / "authorized_keys").exists())

    def test_home_permissions_change_only_for_a_guest_that_logs_in(self):
        with mock.patch.object(AV, "drop_foreign_write") as drop:
            home, _ = self.ssh_setup()
            drop.assert_not_called()
            self.ssh_setup("--accept-vm-ssh")
            drop.assert_called_once_with(str(home))
        self.assertEqual((home / ".ssh" / "authorized_keys").read_text(),
                         "content of alpine-3.24-id_rsa.pub\n")

    def image_run(self, extract, *args, parts=True, ending=".zst", stream=lambda url, dest, debug: False):
        """Run up to launch_qemu() with an image that is still compressed."""
        def download(url, dest, debug=False):
            Path(dest).write_bytes(b"compressed")
            return True

        def optional_parts(url, base_path, debug=False):
            return parts

        def call(command, **kwargs):
            if command[1:] == ["--version"]:
                return 0
            if ending == ".xz":
                self.assertEqual(command[:3], ["xz", "-d", "-c"])
                return extract(kwargs["stdout"])
            self.assertEqual(command[:2], ["zstd", "-d"])
            self.assertEqual(Path(command[2]).read_bytes(), b"compressed")
            return extract(Path(command[4]))

        self.launch.side_effect = OSError("stopped at launch")
        with mock.patch.object(AV, "download_file", download), \
                mock.patch.object(AV, "download_optional_parts", optional_parts), \
                mock.patch.object(AV, "unzstd_url", stream), \
                mock.patch.object(AV, "check_url_exists", lambda url, *rest: url.endswith(ending)), \
                mock.patch.object(AV.subprocess, "call", call), \
                self.downloads_end():
            return self.invoke("--builder", "2.9.0", "--release", "3.24", "--ssh-port", "off",
                               "--vnc", "off", *args)

    def image_files(self):
        return sorted(str(path.relative_to(self.root)).replace(os.sep, "/")
                      for path in self.root.rglob("*") if ".qcow2" in path.name
                      and path != self.image)

    def test_image_appears_only_when_it_is_complete(self):
        image = "data/alpine/v2.9.0/alpine-3.24.qcow2"

        def killed(target):
            target.write_bytes(b"half")
            raise KeyboardInterrupt()

        def corrupt(target):
            target.write_bytes(b"half")
            return 1

        def complete(target):
            target.write_bytes(b"whole image")
            return 0

        with self.assertRaises(KeyboardInterrupt):
            self.image_run(killed)
        self.assertNotIn(image, self.image_files())
        code, _, stderr = self.image_run(corrupt)
        self.assertIn("zstd extraction failed", stderr)
        self.assertNotIn(image, self.image_files())
        self.assertNotIn(image + ".zst", self.image_files())
        code, _, stderr = self.image_run(self.forbidden("extraction"), parts=False)
        self.assertIn("Image download incomplete", stderr)
        self.assertNotIn(image + ".zst", self.image_files())
        code, _, stderr = self.image_run(complete)
        self.assertIn("stopped at launch", stderr)
        self.assertEqual((self.root / image).read_bytes(), b"whole image")

    def test_image_is_extracted_while_it_downloads(self):
        image = "data/alpine/v2.9.0/alpine-3.24.qcow2"
        other = image + ".zst"  # of another run, which extracts it next
        urls = []

        def stream(url, dest, debug):
            urls.append(url)
            Path(dest).write_bytes(b"whole image")
            (self.root / other).write_bytes(b"compressed")
            return True

        killed = self.root / (other + ".part.1-0123abcd")
        killed.parent.mkdir(parents=True)
        killed.write_bytes(b"half")
        now = time.time()
        self.patch(AV.time, "time", lambda: now + 25 * 3600)

        code, _, stderr = self.image_run(self.forbidden("extraction"), stream=stream)
        self.assertIn("stopped at launch", stderr)
        self.assertEqual([url.split("/")[-2:] for url in urls], [["v2.9.0", "alpine-3.24.qcow2.zst"]])
        self.assertEqual(self.image_files(), [image, other])
        self.assertEqual((self.root / image).read_bytes(), b"whole image")

    def test_image_downloaded_before_is_not_downloaded_again(self):
        packed = self.data_dir / "alpine" / "v2.9.0" / "alpine-3.24.qcow2.zst"
        packed.parent.mkdir(parents=True)
        packed.write_bytes(b"compressed")
        code, _, stderr = self.image_run(lambda target: target.write_bytes(b"whole image") and 0,
                                         stream=self.forbidden("download"))
        self.assertIn("stopped at launch", stderr)

    def test_extraction_without_an_image_stops_the_run(self):
        _, _, stderr = self.image_run(lambda target: 0)
        self.assertIn("Extraction failed", stderr)

    def test_image_that_cannot_get_its_name_stops_the_run(self):
        def complete(target):
            target.write_bytes(b"whole image")
            (target.parent / "alpine-3.24.qcow2").mkdir()
            return 0

        _, _, stderr = self.image_run(complete)
        self.assertIn("Extraction failed", stderr)
        self.launch.assert_not_called()

    def test_xz_image_appears_only_when_it_is_complete(self):
        image = self.data_dir / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"
        for rc in (1, 0):
            with self.subTest(rc=rc):
                _, _, stderr = self.image_run(lambda out: out.write(b"image") and rc, ending=".xz",
                                              stream=self.forbidden("zstd"))
                self.assertIn("xz extraction failed" if rc else "stopped at launch", stderr)
                self.assertEqual(image.exists(), not rc)

    def test_image_of_a_running_vm_is_not_replaced(self):
        image = self.data_dir / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"

        def slower(target):
            target.write_bytes(b"fresh image")
            image.write_bytes(b"disk of the VM the other run started")
            return 0

        cached = self.root / "cache" / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"
        for args in ((), ("--cache-dir", str(self.root / "cache")),
                     ("--snapshot", "--cache-dir", str(self.root / "cache"))):
            with self.subTest(args=args):
                for path in (image, cached):
                    if path.exists():
                        path.unlink()
                _, _, stderr = self.image_run(slower, *args)
                self.assertIn("stopped at launch", stderr)
                self.assertEqual(image.read_bytes(), b"disk of the VM the other run started")
                if args:
                    self.assertEqual(cached.read_bytes(), b"fresh image")
                self.assertEqual(len(self.image_files()), 2 if args else 1)

    def test_pull_files_passes_the_excludes(self):
        with mock.patch.object(AV, "_tar_pull_telnet", return_value=True) as pull, \
                mock.patch.object(AV, "telnet_ready", return_value=True):
            code, _, stderr = self.invoke(
                "--attach", "--pull-files", "--ssh-port", "10022", "-v", str(self.root) + ":/work",
                "--sync-exclude", "keep.txt", os_name="redox")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(pull.call_args[1]["excludes"], ["keep.txt"])

    def test_cached_image_appears_only_when_it_is_complete(self):
        cache = self.root / "cache"
        image = self.data_dir / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"
        cached = cache / "alpine" / "v2.9.0" / "alpine-3.24.qcow2"

        def complete(target):
            target.write_bytes(b"whole image")
            return 0

        def cut_short(source, dest, **kwargs):
            Path(dest).write_bytes(b"half")
            raise OSError("no space left")

        def killed(source, dest, **kwargs):
            Path(dest).write_bytes(b"half")
            self.assertNotIn(Path(dest), (image, cached))
            raise KeyboardInterrupt()

        with mock.patch.object(AV.shutil, "copy2", killed), self.assertRaises(KeyboardInterrupt):
            self.image_run(complete, "--cache-dir", str(cache))
        self.assertFalse(cached.exists())
        self.assertFalse(image.exists())

        with mock.patch.object(AV.shutil, "copy2", cut_short):
            _, _, stderr = self.image_run(complete, "--cache-dir", str(cache))
        self.assertIn("Caching image failed", stderr)
        self.assertEqual(list(cached.parent.iterdir()), [])
        self.assertFalse(image.exists())

        _, _, stderr = self.image_run(complete, "--cache-dir", str(cache))
        self.assertIn("stopped at launch", stderr)
        self.assertEqual((image.read_bytes(), cached.read_bytes()), (b"whole image",) * 2)
        image.unlink()

        with mock.patch.object(AV.shutil, "copy2", cut_short):
            _, _, stderr = self.image_run(self.forbidden("extraction"), "--cache-dir", str(cache))
        self.assertIn("Copying cached image failed", stderr)
        self.assertFalse(image.exists())
        self.assertEqual(cached.read_bytes(), b"whole image")

    def test_snapshot_moves_the_image_into_the_cache(self):
        cache = self.root / "cache"

        def complete(target):
            target.write_bytes(b"whole image")
            return 0

        _, _, stderr = self.image_run(complete, "--snapshot", "--cache-dir", str(cache))
        self.assertIn("stopped at launch", stderr)
        self.assertEqual(self.image_files(), ["cache/alpine/v2.9.0/alpine-3.24.qcow2"])

    def test_data_directory_is_no_cache(self):
        # The VM would write to the image that the cache keeps.
        def complete(target):
            target.write_bytes(b"whole image")
            return 0

        # A folder that ends like a compressed image loses its ending.
        for data_dir in (self.data_dir, self.root / "data.xz"):
            with self.subTest(data_dir=data_dir.name):
                _, _, stderr = self.image_run(complete, "--cache-dir", str(self.data_dir),
                                              "--data-dir", str(data_dir))
                self.assertIn("Caching image failed", stderr)
                self.launch.assert_not_called()

    def test_failed_move_into_the_cache_leaves_nothing_there(self):
        def cut_short(source, dest):
            Path(dest).write_bytes(b"half")
            raise OSError("no space left")

        def complete(target):
            target.write_bytes(b"whole image")
            return 0

        cache = self.root / "cache"
        with mock.patch.object(AV.shutil, "move", cut_short):
            _, _, stderr = self.image_run(complete, "--snapshot", "--cache-dir", str(cache))
        self.assertIn("Caching image failed", stderr)
        self.assertEqual([p for p in cache.rglob("*") if p.is_file()], [])

    def test_status_file_may_not_name_a_boot_asset(self):
        cache = self.root / "cache"
        for root in (self.data_dir, cache):
            for name, what in (("openbios-ppc", "a VM boot asset"),
                               ("openbios-sparc64.elf", "a VM boot asset"),
                               ("RISCOS.IMG", "a VM boot asset"),
                               ("netbsd-11.1-alpha-kernel", "a VM kernel"),
                               ("netbsd-11.0-microvm-kernel", "a VM kernel")):
                with self.subTest(root=root.name, name=name):
                    target = root / "netbsd" / "v2.9.0" / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(b"keep")
                    code, _, stderr = self.invoke("--builder", "2.9.0", "--release", "11.1",
                                                  "--arch", "powerpc", "--cache-dir", str(cache),
                                                  "--status-file", str(target), os_name="netbsd")
                    self.assertEqual((code, stderr), (1, "Error: --status-file conflicts with {} at {}.\n"
                                                      .format(what, target)))
                    self.assertEqual(target.read_bytes(), b"keep")
        self.find_qemu.assert_not_called()
        self.launch.assert_not_called()

    def test_seed_rejects_armv7_before_host_checks(self):
        self.assert_cli_error(("--arch", "armv7", "--seed", str(self.seed)),
                              "--seed is not supported on armv7")

    def test_status_conflicts_with_input_files(self):
        for flag, path in (("--qcow2", self.image), ("--seed", self.seed),
                           ("--firmware", self.firmware), ("--firmware-vars", self.firmware),
                           ("--remote-vnc-link-file", self.status_path), ("--qmp", self.status_path),
                           ("--mon", self.status_path)):
            with self.subTest(flag=flag):
                arg = "unix:" + str(path) if flag == "--mon" else str(path)
                self.assert_cli_error(("--status-file", str(path), flag, arg),
                                      "--status-file conflicts with {} at {}.".format(flag, path))

    def test_status_directory_rejected_before_host_checks(self):
        self.assert_cli_error(("--status-file", str(self.root)),
                              "--status-file must not be a directory: {}".format(self.root))

    def test_status_conflicts_with_resolved_ssh_sidecars(self):
        directory, name = self.release_image("alpine", "3.24", {"transport": "ssh"})
        for suffix in ("-host.id_rsa", "-id_rsa.pub"):
            (directory / (name + suffix)).write_bytes(b"existing SSH sidecar")
        for suffix, role in (("-host.id_rsa", "private"), ("-id_rsa.pub", "public")):
            target = directory / (name + suffix)
            with self.subTest(suffix=suffix):
                code, _, stderr = self.invoke("--builder", "2.9.0", "--release", "3.24",
                                              "--status-file", str(target))
                self.assertEqual(code, 1)
                self.assertEqual(stderr, "Error: --status-file conflicts with the VM SSH {} key at {}.\n"
                                 .format(role, target))
                self.assertEqual(target.read_bytes(), b"existing SSH sidecar")
        self.launch.assert_not_called()

    def test_starting_status_is_written_before_host_checks(self):
        def fail_discovery(binary):
            state = self.read_status()
            self.assertEqual(state["state"], "starting")
            self.assertEqual(state["os"], "alpine")
            for key in ("qemu_pid", "arch", "accel", "serial_log", "ssh_port", "forwards"):
                self.assertIsNone(state[key], key)
            AV.fatal("fake host discovery failure")

        self.find_qemu.side_effect = fail_discovery
        code, _, stderr = self.invoke("--qcow2", str(self.image), "--status-file", str(self.status_path))
        self.assertEqual((code, stderr), (1, "Error: fake host discovery failure\n"))
        state = self.read_status()
        self.assertEqual((state["state"], state["exit_code"], state["stop_reason"]),
                         ("failed", 1, "error"))
        self.launch.assert_not_called()

    def test_starting_and_failed_status_when_launch_fails(self):
        def fail_launch(*args, **kwargs):
            state = self.read_status()
            self.assertEqual(state["state"], "starting")
            self.assertIsNone(state["qemu_pid"])
            self.assertEqual(state["accel"], "tcg")
            raise OSError("fake launch failure")

        self.launch.side_effect = fail_launch
        code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                      "--ssh-port", "off", "--status-file", str(self.status_path))
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "Error: Failed to start QEMU: fake launch failure\n")
        state = self.read_status()
        self.assertEqual((state["state"], state["exit_code"], state["stop_reason"]),
                         ("failed", 1, "error"))
        self.assertFalse(Path("{}.tmp.{}".format(self.status_path, os.getpid())).exists())

    def read_status(self):
        return json.loads(self.status_path.read_text(encoding="ascii"))

    def test_main_marks_unready_record_failed_on_any_unsuccessful_exit(self):
        def returns(code):
            return lambda: code

        def raises(exc):
            def run():
                raise exc
            return run

        cases = (
            (returns(0), None, False), (returns(None), None, False),
            (returns(3), None, True),
            (raises(SystemExit(0)), SystemExit, False), (raises(SystemExit(None)), SystemExit, False),
            (raises(SystemExit(2)), SystemExit, True), (raises(SystemExit("message")), SystemExit, True),
            (raises(KeyboardInterrupt()), KeyboardInterrupt, True),
            (raises(RuntimeError("unexpected")), RuntimeError, True),
        )
        for run, raised, abandoned in cases:
            status = mock.Mock()

            def fake_main(holder, run=run, status=status):
                holder.append(status)
                return run()

            with self.subTest(raised=raised, abandoned=abandoned), \
                    mock.patch.object(AV, "_main", side_effect=fake_main):
                if raised is None:
                    AV.main()
                else:
                    with self.assertRaises(raised):
                        AV.main()
                self.assertEqual(status.abandoned.called, abandoned)
                status.close.assert_called_once_with()

    def test_ctrl_c_before_launch_leaves_a_failed_record(self):
        def interrupt(binary):
            self.assertEqual(self.read_status()["state"], "starting")
            raise KeyboardInterrupt

        self.find_qemu.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.invoke("--qcow2", str(self.image), "--status-file", str(self.status_path))
        state = self.read_status()
        self.assertEqual((state["state"], state["exit_code"], state["stop_reason"]),
                         ("failed", 1, "error"))
        self.assertNotIn(AV._QemuStatus.failed, [getattr(hook, "__func__", None)
                                                 for hook in AV._fatal_hooks])
        self.launch.assert_not_called()

    def test_qemu_that_hangs_on_version_stops_before_launch(self):
        def hang(qemu_bin, args, **options):
            AV._qemu_probe_hung.add(qemu_bin)
            return None

        AV.run_qemu_probe.side_effect = hang
        with mock.patch.object(AV, "_qemu_probe_hung", set()):
            code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off")
        self.assertEqual(code, 1)
        self.assertEqual(
            stderr,
            "Error: QEMU {} did not exit within {} s when asked for --version. This "
            "QEMU build looks broken (a Windows build can stop on an error "
            "dialog, such as a missing DLL); install a different QEMU build.\n"
            .format(self.qemu_bin, AV.QEMU_PROBE_TIMEOUT_SEC))
        self.launch.assert_not_called()

    def test_qemu_that_hangs_on_version_leaves_a_failed_status_record(self):
        def hang(qemu_bin, args, **options):
            AV._qemu_probe_hung.add(qemu_bin)
            return None

        AV.run_qemu_probe.side_effect = hang
        with mock.patch.object(AV, "_qemu_probe_hung", set()):
            code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                          "--status-file", str(self.status_path))
        self.assertEqual(code, 1)
        self.assertIn("did not exit within", stderr)
        state = self.read_status()
        self.assertEqual((state["state"], state["exit_code"], state["stop_reason"]),
                         ("failed", 1, "error"))
        self.launch.assert_not_called()

    def test_accel_probe_timeout_is_named_as_the_reason(self):
        self.kvm_exists = self.kvm_writable = True

        def hang_on_accel(qemu_bin, args, **options):
            if list(args) == ["--version"]:
                return b"QEMU emulator version 11.0.0\n"
            AV._qemu_probe_hung.add(qemu_bin)
            return None

        AV.run_qemu_probe.side_effect = hang_on_accel
        reason = ("QEMU qemu did not answer within {} s when asked which accelerators "
                  "it has".format(AV.QEMU_PROBE_TIMEOUT_SEC))
        with mock.patch.object(AV, "qemu_has_accel", REAL_QEMU_HAS_ACCEL), \
                mock.patch.object(AV, "_accel_help_cache", {}), \
                mock.patch.object(AV, "_qemu_probe_hung", set()):
            code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                          "--dry-run", "--require-accel")
            self.assertEqual((code, stderr), (1, (
                "Error: --require-accel: host arch x86_64, guest arch x86_64: {}. "
                "QEMU was not started.\n".format(reason))))
            code, stdout, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                               "--dry-run")
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("Warning: {}; falling back to TCG.".format(reason), stdout)
        argv = json.loads(stdout.splitlines()[-1])["qemu"]
        self.assertIn("accel=tcg,", argv[argv.index("-machine") + 1])

    def test_a_probe_that_hung_in_an_earlier_launch_is_forgotten(self):
        with mock.patch.object(AV, "_qemu_probe_hung", {self.qemu_bin}):
            code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                          "--dry-run")
        self.assertEqual((code, stderr), (0, ""))

    def test_launch_logs_the_version_query_outcome(self):
        for reply, logged in ((b"QEMU emulator version 11.0.0\n",
                               "QEMU: QEMU emulator version 11.0.0 ({})"),
                              (b"", "QEMU: ? ({})"),
                              (None, "QEMU: version query failed ({})")):
            with self.subTest(reply=reply):
                AV.run_qemu_probe.reset_mock()
                AV.run_qemu_probe.return_value = reply
                code, stdout, stderr = self.invoke("--qcow2", str(self.image), "--vnc",
                                                   "off", "--dry-run", "--debug")
                self.assertEqual((code, stderr), (0, ""))
                self.assertIn(logged.format(self.qemu_bin), stdout)
                self.assertIn(mock.call(self.qemu_bin, ["--version"], stderr=AV.DEVNULL,
                                        check=True),
                              AV.run_qemu_probe.call_args_list)

    def test_dependency_gate_asks_only_for_the_tools_each_mode_uses(self):
        self.which.side_effect = lambda name: None
        self.release_image("alpine", "3.24")
        for args, missing in (
                (("--qcow2", str(self.image)), "ssh"),
                (("--builder", "2.9.0", "--release", "3.24", "--ssh-port", "off"), "zstd")):
            with self.subTest(args=args):
                code, _, stderr = self.invoke(*args)
                self.assertEqual(code, 1)
                prefix = ("Error: Required tool(s) not found (searched PATH and common"
                          " install locations): ")
                self.assertTrue(stderr.startswith(prefix), stderr)
                self.assertEqual(stderr[len(prefix):].splitlines()[0], missing)
        self.launch.assert_not_called()

    def test_ssh_off_checks_early_exit_before_marking_running(self):
        child = mock.Mock(pid=321, returncode=7, stdout=io.BytesIO(), stderr=io.BytesIO(b"startup error"))

        def check_child():
            self.assertEqual(self.read_status()["state"], "booting")
            return 7

        child.poll.side_effect = check_child
        self.launch.side_effect = None
        self.launch.return_value = child
        code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                      "--ssh-port", "off", "--status-file", str(self.status_path))
        self.assertEqual(code, 1)
        self.assertIn("QEMU exited immediately", stderr)
        self.assertEqual(self.read_status()["state"], "failed")

    def test_ssh_waits_for_a_port_that_reacts(self):
        class LoggedIn(Exception):
            pass

        events = []
        clock = self.patch(AV.time, "time", mock.Mock(return_value=1000.0))
        AV.time.sleep.side_effect = events.append
        first = mock.Mock(pid=321)
        first.poll.side_effect = lambda: 0 if first.terminate.called else None
        boots = [first, mock.Mock(pid=322, **{"poll.return_value": None})]
        logins = ["hangs", "fails", "fails, too late"] * 2

        def launch(*_, **__):
            events.append("boot")
            return boots.pop(0)

        def silent_rounds(port):
            self.assertEqual(port, 10022)
            for _ in range(2):
                events.append("silent")
                clock.return_value += 10
                yield True
            events.append("reacts")
            clock.return_value += 10

        def login(cmd, timeout_seconds, **_):
            self.assertEqual((cmd[0], cmd[-1], timeout_seconds), ("ssh", "exit", 5))
            events.append("ssh " + logins.pop(0))
            if not logins:
                raise LoggedIn()
            if events[-1] == "ssh hangs":
                return None, True
            if events[-1] == "ssh fails, too late":
                clock.return_value += 600
            return 255, False

        self.launch.side_effect = launch
        self.port_rounds.side_effect = silent_rounds
        self.kvm_exists = self.kvm_writable = True
        with mock.patch.object(AV, "call_with_timeout", side_effect=login), \
                mock.patch.object(AV, "_dump_boot_debug_snapshot"), \
                mock.patch.object(AV, "get_vm_ip_from_monitor",
                                  side_effect=lambda _: events.append("address?")), \
                mock.patch.object(AV, "probe_guest_by_ip_sweep", return_value=None), \
                self.assertRaises(LoggedIn):
            self.invoke("--qcow2", str(self.image), "--vnc", "off", "--boot-timeout-sec", "600")
        # The numbers are pauses: none after a silent port or a hanging ssh.
        # Once the port has reacted ssh goes on alone, also after it hung.
        waited = ["silent", "silent", "address?", "reacts", "ssh hangs", "address?", "ssh fails"]
        gave_up = [1, "ssh fails, too late", "address?", 1, "address?", 1.5]
        self.assertEqual(events, ["boot", 1] + waited + gave_up +
                         ["boot", 1] + waited + [2, "ssh fails, too late"])

    def boot_twice(self, login, address=lambda _: None):
        """The first boot times out at its first ssh, the second ends there."""
        class LoggedIn(Exception):
            pass

        clock = self.patch(AV.time, "time", mock.Mock(return_value=1000.0))
        first = mock.Mock(pid=321)
        first.poll.side_effect = lambda: 0 if first.terminate.called else None
        self.launch.side_effect = [first, mock.Mock(pid=322, **{"poll.return_value": None})]

        def call_with_timeout(cmd, timeout_seconds, **_):
            self.assertEqual((cmd[0], cmd[-1]), ("ssh", "exit"))
            login(timeout_seconds)
            if self.launch.call_count == 2:
                raise LoggedIn()
            clock.return_value += 600
            return 255, False

        with mock.patch.object(AV, "call_with_timeout", side_effect=call_with_timeout), \
                mock.patch.object(AV, "_dump_boot_debug_snapshot"), \
                mock.patch.object(AV, "get_vm_ip_from_monitor", side_effect=address), \
                mock.patch.object(AV, "get_vm_ip_from_serial", return_value=None), \
                mock.patch.object(AV, "probe_guest_by_ip_sweep", return_value=None), \
                self.assertRaises(LoggedIn):
            self.invoke("--qcow2", str(self.image), "--vnc", "off", "--boot-timeout-sec", "600")

    def test_moved_guest_gets_ssh_at_once(self):
        # The connections of silent_port_rounds() still wait at the old address.
        events = []

        def silent_rounds(_):
            for _ in range(5):
                events.append("silent")
                AV.time.time.return_value += 10
                yield True

        def address(_):
            return "192.168.122.20" if events[-1] == "silent" else None

        def rewrite(*_, **__):
            events.append("rewritten")
            return True

        self.kvm_exists = self.kvm_writable = True
        self.port_rounds.side_effect = silent_rounds
        with mock.patch.object(AV, "rewrite_hostfwd_target", side_effect=rewrite):
            self.boot_twice(lambda _: events.append("ssh"), address)
        self.assertEqual(events, ["silent", "silent", "rewritten", "ssh"] * 2)

    def test_emulated_guest_gets_ssh_only(self):
        timeouts = []
        self.boot_twice(timeouts.append)
        self.assertEqual(timeouts, [15, 15])
        self.port_rounds.assert_not_called()

    def test_console_marks_running_before_waiting(self):
        child = mock.Mock(pid=321, returncode=0)
        self.launch.side_effect = None
        self.launch.return_value = child

        def wait():
            state = self.read_status()
            self.assertEqual((state["state"], state["qemu_pid"]), ("running", child.pid))
            return child.returncode

        child.wait.side_effect = wait
        code, _, stderr = self.invoke("--qcow2", str(self.image), "--vnc", "off",
                                      "--console", "--status-file", str(self.status_path))
        self.assertEqual((code, stderr), (None, ""))
        self.assertEqual(self.read_status()["state"], "stopped")

    def test_local_control_off_run_does_not_require_ssh_or_zstd(self):
        self.which.side_effect = lambda name: None
        child = mock.Mock(pid=321)
        child.poll.return_value = None
        self.launch.side_effect = None
        self.launch.return_value = child
        with mock.patch.object(AV.os, "chmod", self.forbidden("chmod with control off")):
            code, stdout, stderr = self.invoke(
                "--qcow2", str(self.image), "--vnc", "off", "--ssh-port", "off",
                "--status-file", str(self.status_path))
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("QEMU started without a control channel", stdout)
        self.assertNotIn(mock.call("ssh"), self.which.call_args_list)
        self.assertNotIn(mock.call("zstd"), self.which.call_args_list)
        self.assertEqual(self.read_status()["state"], "running")
        self.assertIsNone(self.read_status()["ssh_port"])

    def test_loopback_disables_browserless_remote_vnc(self):
        AV.is_browser_available.return_value = False
        child = mock.Mock(pid=321)
        child.poll.return_value = None
        self.launch.side_effect = None
        self.launch.return_value = child
        self.popen.side_effect = None
        self.popen.return_value = child
        code, stdout, stderr = self.invoke("--qcow2", str(self.image), "--ssh-port", "off",
                                           "--loopback-only")
        self.assertEqual((code, stderr), (0, ""))
        proxy_args = self.popen.call_args[0][0]
        internal = proxy_args.index("--internal-vnc-proxy")
        self.assertEqual(proxy_args[internal + 9:internal + 11], ["127.0.0.1", "0"])
        self.assertNotIn("Also accessible at", stdout)

    def test_loopback_disables_cloud_shell_remote_vnc_default_once(self):
        AV.is_browser_available.return_value = False
        with mock.patch.dict(os.environ, {"GOOGLE_CLOUD_SHELL": "true"}), \
                mock.patch.object(AV.os, "makedirs", self.forbidden("mkdir in dry-run")):
            code, stdout, stderr = self.invoke("--dry-run", "--qcow2", str(self.image),
                                               "--loopback-only")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout.count("Disabling the Cloud Shell remote VNC default with --loopback-only."), 1)
        self.assertIn("qemu", json.loads(stdout.splitlines()[-1]))
        self.launch.assert_not_called()

    def test_dry_run_does_not_probe_unix_sockets(self):
        hmp = self.root / "hmp.sock"
        qmp = self.root / "qmp.sock"
        with mock.patch.object(AV, "unix_socket_exists", self.forbidden("Unix socket probe")) as probe:
            code, stdout, stderr = self.invoke("--dry-run", "--qcow2", str(self.image),
                                               "--mon", "unix:" + str(hmp), "--qmp", str(qmp))
        self.assertEqual((code, stderr), (0, ""))
        argv = json.loads(stdout.splitlines()[-1])["qemu"]
        self.assertIn("unix:{},server=on,wait=off".format(hmp), argv)
        self.assertIn("unix:{},server=on,wait=off".format(qmp), argv)
        probe.assert_not_called()
        self.launch.assert_not_called()

    def test_status_rejects_nonregular_destination(self):
        with mock.patch.object(AV.os, "lstat", return_value=mock.Mock(st_mode=stat.S_IFIFO)):
            code, _, stderr = self.invoke("--status-file", str(self.status_path))
        self.assertEqual(code, 1)
        self.assertIn("Error: --status-file must be a regular file or symlink:", stderr)
        self.launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
