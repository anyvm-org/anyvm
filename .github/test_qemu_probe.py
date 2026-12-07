import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ANYVM = os.path.join(os.path.dirname(HERE), "anyvm.py")


def load_anyvm():
    spec = importlib.util.spec_from_file_location("anyvm_probe_under_test", ANYVM)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "argv", ["anyvm.py"]):
        spec.loader.exec_module(module)
    return module


AV = load_anyvm()


class FakeQemu:
    """A Python child standing in for a QEMU binary: run_qemu_probe(bin, args)
    runs [bin] + args, so bin is the interpreter and args start with -c."""

    def __init__(self, code):
        self.args = ["-c", code]


class RunQemuProbeTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(AV, "_qemu_probe_hung", set())
        patcher.start()
        self.addCleanup(patcher.stop)

    def probe(self, code, **options):
        return AV.run_qemu_probe(sys.executable, FakeQemu(code).args, **options)

    def test_returns_stdout_and_merges_stderr_by_default(self):
        out = self.probe("import sys; print('out'); sys.stdout.flush(); "
                         "sys.stderr.write('err\\n')")
        self.assertEqual(out.decode().split(), ["out", "err"])

    def test_discards_stderr_when_asked(self):
        out = self.probe("import sys; print('out'); sys.stderr.write('err\\n')",
                         stderr=subprocess.DEVNULL)
        self.assertEqual(out.decode().split(), ["out"])

    def test_nonzero_exit_counts_as_failure_only_with_check(self):
        code = "print('partial'); raise SystemExit(3)"
        self.assertIsNone(self.probe(code, check=True))
        self.assertEqual(self.probe(code).decode().strip(), "partial")
        self.assertEqual(self.probe("print('ok')", check=True).decode().strip(), "ok")

    def test_missing_binary_and_empty_name_return_none(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = os.path.join(directory, "no-such-qemu")
            self.assertIsNone(AV.run_qemu_probe(missing, ["--version"]))
        self.assertIsNone(AV.run_qemu_probe("", ["--version"]))
        self.assertIsNone(AV.run_qemu_probe(None, ["--version"]))
        # Popen raises ValueError for an embedded NUL.
        self.assertIsNone(AV.run_qemu_probe("qemu\x00bad", ["--version"]))

    def test_hung_binary_is_killed_and_not_probed_again(self):
        started = time.monotonic()
        stdout = io.StringIO()
        with mock.patch.object(AV, "QEMU_PROBE_TIMEOUT_SEC", 0.5), \
                contextlib.redirect_stdout(stdout):
            self.assertIsNone(self.probe("import time; time.sleep(60)"))
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn(sys.executable, AV._qemu_probe_hung)
        self.assertIn("Warning: QEMU {} did not exit within 0.5 s when asked for "
                      "`-c import time; time.sleep(60)`; it was stopped and is not "
                      "asked anything else in this launch.".format(sys.executable),
                      stdout.getvalue())
        with mock.patch.object(AV.subprocess, "Popen",
                               side_effect=AssertionError("probed a hung binary again")):
            self.assertIsNone(self.probe("print('never runs')"))

    def fake_probe(self, *communicate_results):
        """run_qemu_probe on a mock child whose communicate() calls return or
        raise the given results in turn; returns (result or exception, proc)."""
        proc = mock.Mock()
        proc.communicate.side_effect = list(communicate_results)
        with mock.patch.object(AV.subprocess, "Popen", return_value=proc), \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                return AV.run_qemu_probe("qemu-fake", ["--version"]), proc
            except BaseException as error:
                return error, proc

    def test_interrupt_kills_the_child_and_is_raised_again(self):
        for interrupt in (KeyboardInterrupt(), AV._AnyvmStopRequest()):
            with self.subTest(interrupt=type(interrupt).__name__):
                result, proc = self.fake_probe(interrupt, (b"", None))
                self.assertIs(result, interrupt)
                proc.kill.assert_called_once_with()
                self.assertEqual(proc.communicate.call_args_list[-1], mock.call(timeout=5))
                self.assertNotIn("qemu-fake", AV._qemu_probe_hung)

    def test_output_read_error_kills_the_child_and_returns_none(self):
        for results, timed_out in (
                ([OSError("pipe read failed"), (b"", None)], False),
                ([OSError("pipe read failed"), OSError("reap failed")], False),
                ([subprocess.TimeoutExpired("qemu", 15), OSError("reap failed")], True)):
            with self.subTest(results=results):
                AV._qemu_probe_hung.clear()
                result, proc = self.fake_probe(*results)
                self.assertIsNone(result)
                proc.kill.assert_called_once_with()
                self.assertEqual(proc.communicate.call_args_list[-1], mock.call(timeout=5))
                # Only a timeout marks the binary as hung.
                self.assertEqual("qemu-fake" in AV._qemu_probe_hung, timed_out)

    def test_kill_that_does_not_reap_still_returns(self):
        proc = mock.Mock()
        proc.communicate.side_effect = [subprocess.TimeoutExpired("qemu", 15),
                                        subprocess.TimeoutExpired("qemu", 5)]
        with mock.patch.object(AV.subprocess, "Popen", return_value=proc), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(AV.run_qemu_probe("qemu-hung", ["--version"]))
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.communicate.call_args_list[-1], mock.call(timeout=5))
        self.assertIn("qemu-hung", AV._qemu_probe_hung)

    def test_refused_kill_still_waits_bounded_and_returns_none(self):
        proc = mock.Mock()
        proc.communicate.side_effect = [subprocess.TimeoutExpired("qemu", 15),
                                        (b"", None)]
        proc.kill.side_effect = PermissionError(13, "Access is denied")
        with mock.patch.object(AV.subprocess, "Popen", return_value=proc), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(AV.run_qemu_probe("qemu-stuck", ["--version"]))
        self.assertEqual(proc.communicate.call_args_list,
                         [mock.call(timeout=AV.QEMU_PROBE_TIMEOUT_SEC),
                          mock.call(timeout=5)])
        self.assertIn("qemu-stuck", AV._qemu_probe_hung)


class QemuProbeCallerTests(unittest.TestCase):
    def setUp(self):
        for name, value in (("_qemu_probe_hung", set()), ("_accel_help_cache", {})):
            patcher = mock.patch.object(AV, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_callers_use_the_bounded_probe(self):
        replies = {
            ("--version",): b"QEMU emulator version 11.1.0 (v11.1.0)\n",
            ("-accel", "help"): b"Accelerators supported in QEMU binary:\ntcg\nwhpx\n",
            ("-audiodev", "help"): b"Available audio drivers:\nnone\ndsound\n",
            ("-cpu", "help"): b"x86 base\n  EPYC-Genoa-v2  AMD EPYC-Genoa-v2 Processor\n",
        }
        calls = []

        def probe(qemu_bin, args, stderr=subprocess.STDOUT, check=False):
            calls.append((tuple(args), stderr, check))
            return replies[tuple(args)]

        with mock.patch.object(AV, "run_qemu_probe", side_effect=probe):
            self.assertEqual(AV.qemu_version("qemu"), (11, 1))
            self.assertTrue(AV.qemu_has_accel("qemu", "whpx"))
            self.assertFalse(AV.qemu_has_accel("qemu", "kvm"))
            self.assertTrue(AV.check_qemu_audio_backend("qemu", "dsound"))
            self.assertFalse(AV.check_qemu_audio_backend("qemu", "vnc"))
            self.assertIn("EPYC-Genoa-v2", AV.qemu_cpu_models("qemu"))
        self.assertIn((("--version",), subprocess.DEVNULL, True), calls)
        self.assertIn((("-cpu", "help"), subprocess.DEVNULL, True), calls)
        self.assertIn((("-accel", "help"), subprocess.STDOUT, False), calls)
        self.assertIn((("-audiodev", "help"), subprocess.STDOUT, False), calls)
        # The accel list is cached per binary: one probe for both questions.
        self.assertEqual(sum(1 for call in calls if call[0] == ("-accel", "help")), 1)

    def test_failed_accel_probe_is_not_cached(self):
        with mock.patch.object(AV, "run_qemu_probe",
                               side_effect=[None, b"Accelerators:\ntcg\nkvm\n"]) as probe:
            self.assertFalse(AV.qemu_has_accel("qemu", "kvm"))
            self.assertTrue(AV.qemu_has_accel("qemu", "kvm"))
            self.assertTrue(AV.qemu_has_accel("qemu", "tcg"))
        self.assertEqual(probe.call_count, 2)

    def test_callers_treat_a_failed_probe_as_unknown(self):
        with mock.patch.object(AV, "run_qemu_probe", return_value=None):
            self.assertIsNone(AV.qemu_version("qemu"))
            self.assertFalse(AV.qemu_has_accel("qemu", "whpx"))
            self.assertFalse(AV.check_qemu_audio_backend("qemu", "vnc"))
            self.assertEqual(AV.qemu_cpu_models("qemu"), set())
        with mock.patch.object(AV, "run_qemu_probe", return_value=b"no version here\n"):
            self.assertIsNone(AV.qemu_version("qemu2"))

    def test_version_with_too_many_digits_is_unknown(self):
        # Python 3.11+ refuses int() of more than 4300 digits by default.
        reply = b"QEMU emulator version " + b"9" * 5000 + b".0\n"
        with mock.patch.object(AV, "run_qemu_probe", return_value=reply):
            self.assertIsNone(AV.qemu_version("qemu"))

    def test_help_lists_searches_both_streams_and_ignores_the_exit_code(self):
        calls = []

        def probe(qemu_bin, args, stderr=subprocess.STDOUT, check=False):
            calls.append((qemu_bin, tuple(args), stderr, check))
            return b'name "virtio-vga-gl", bus PCI\n'

        with mock.patch.object(AV, "run_qemu_probe", side_effect=probe):
            self.assertTrue(AV.qemu_help_lists("qemu", "-device", '"virtio-vga-gl"'))
            self.assertFalse(AV.qemu_help_lists("qemu", "-display", "egl-headless"))
        self.assertEqual(calls, [("qemu", ("-device", "help"), subprocess.STDOUT, False),
                                 ("qemu", ("-display", "help"), subprocess.STDOUT, False)])
        with mock.patch.object(AV, "run_qemu_probe", return_value=None):
            self.assertFalse(AV.qemu_help_lists("qemu", "-device", '"virtio-vga-gl"'))

    def test_help_lists_bounds_the_wait_after_killing_a_hung_qemu(self):
        # A child that inherited stdout can keep the pipe open after the kill.
        proc = mock.Mock()
        proc.communicate.side_effect = [subprocess.TimeoutExpired("qemu", 15),
                                        subprocess.TimeoutExpired("qemu", 5)]
        with mock.patch.object(AV.subprocess, "Popen", return_value=proc), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(AV.qemu_help_lists("qemu", "-device", '"virtio-vga-gl"'))
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.communicate.call_args_list,
                         [mock.call(timeout=AV.QEMU_PROBE_TIMEOUT_SEC),
                          mock.call(timeout=5)])


class WindowsQemuPinTests(unittest.TestCase):
    """Chocolatey's qemu 2026.12.5 hangs on an SDL3 dialog, so the Windows CI
    legs pin qemu. `choco install --version` applies to every package on the
    command line, so qemu must be installed on its own. Update this test when
    the pin is lifted or moved."""

    VERSION = "2026.8.11"
    PIN = "choco install -y --no-progress qemu --version={} &&".format(VERSION)
    REST = {"testrun.yml": "choco install -y --no-progress zstandard rsync && exit 0",
            "testwindows.yml": "choco install -y --no-progress zstandard && exit 0"}

    def test_every_qemu_install_is_pinned_and_alone(self):
        workflows = os.path.join(HERE, "workflows")
        pinned = 0
        for name in sorted(os.listdir(workflows)):
            with open(os.path.join(workflows, name), encoding="utf-8") as handle:
                lines = [line.strip() for line in handle.read().splitlines()]
            for index, line in enumerate(lines):
                if "choco install" not in line or " qemu" not in line:
                    continue
                with self.subTest(workflow=name, line=index + 1):
                    self.assertEqual(line, self.PIN)
                    self.assertEqual(lines[index + 1], self.REST[name])
                    pinned += 1
        self.assertEqual(pinned, 4)

    def test_user_facing_advice_names_the_same_pin(self):
        advice = "choco install qemu --version={}".format(self.VERSION)
        with mock.patch.object(AV, "IS_WINDOWS", True):
            self.assertIn("(or: {};".format(advice), AV.deps_install_hint())
        with open(os.path.join(os.path.dirname(HERE), "README.md"), encoding="utf-8") as handle:
            readme = [line.strip() for line in handle.read().splitlines()]
        self.assertIn(advice, readme)
        self.assertNotIn("choco install qemu", readme)


if __name__ == "__main__":
    unittest.main()
