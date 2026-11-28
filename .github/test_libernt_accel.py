import importlib.util
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ANYVM = os.path.join(os.path.dirname(HERE), "anyvm.py")


def load_anyvm():
    spec = importlib.util.spec_from_file_location("anyvm_under_test", ANYVM)
    mod = importlib.util.module_from_spec(spec)
    saved = sys.argv
    sys.argv = ["anyvm.py"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = saved
    return mod


AV = load_anyvm()

AMD_GUEST = "vendor_id\t: AuthenticAMD\nflags\t\t: fpu sse svm hypervisor\n"
AMD_METAL = "vendor_id\t: AuthenticAMD\nflags\t\t: fpu sse svm\n"
INTEL_GUEST = "vendor_id\t: GenuineIntel\nflags\t\t: fpu sse vmx hypervisor\n"
WSL_RELEASE = "6.18.58.1-microsoft-standard-WSL2\n"
GENERIC_RELEASE = "6.8.0-45-generic\n"
MISSING = FileNotFoundError(2, "missing")


class HostIsAmdHypervGuestTests(unittest.TestCase):
    def probe(self, plat, cpuinfo, vmbus, osrelease=MISSING):
        """Each input: a value, or an exception instance to raise.
        Returns (result, paths read in order)."""
        files = {"/proc/cpuinfo": cpuinfo, "/proc/sys/kernel/osrelease": osrelease}
        read = []

        def fake_open(path, *args, **kwargs):
            read.append(path)
            data = files[path]
            if isinstance(data, Exception):
                raise data
            if isinstance(data, io.IOBase):
                return data
            return io.StringIO(data)

        def fake_listdir(path):
            read.append(path)
            self.assertEqual(path, "/sys/bus/vmbus/devices")
            if isinstance(vmbus, Exception):
                raise vmbus
            return vmbus

        with mock.patch.dict(AV.__dict__, {"open": fake_open}), \
                mock.patch.object(AV.os, "listdir", fake_listdir), \
                mock.patch.object(AV.sys, "platform", plat):
            result = AV.host_is_amd_hyperv_guest()
        return result, read

    def test_vmbus_devices(self):
        self.assertEqual(self.probe("linux", AMD_GUEST, ["dev0", "dev1"]),
                         (True, ["/proc/cpuinfo", "/sys/bus/vmbus/devices"]))

    def test_hidden_vmbus_but_wsl_kernel(self):
        self.assertEqual(self.probe("linux", AMD_GUEST, PermissionError(13, "denied"),
                                    WSL_RELEASE)[0], True)

    def test_empty_vmbus_generic_kernel(self):
        self.assertEqual(self.probe("linux", AMD_GUEST, [], GENERIC_RELEASE)[0], False)

    def test_no_vmbus_no_osrelease(self):
        self.assertEqual(self.probe("linux", AMD_GUEST, MISSING, MISSING)[0], False)

    def test_amd_bare_metal(self):
        self.assertEqual(self.probe("linux", AMD_METAL, ["dev0"], WSL_RELEASE),
                         (False, ["/proc/cpuinfo"]))

    def test_intel_hyperv_guest(self):
        self.assertEqual(self.probe("linux", INTEL_GUEST, ["dev0"], WSL_RELEASE),
                         (False, ["/proc/cpuinfo"]))

    def test_empty_cpuinfo(self):
        self.assertEqual(self.probe("linux", "", ["dev0"], WSL_RELEASE),
                         (False, ["/proc/cpuinfo"]))

    def test_cpuinfo_unreadable(self):
        self.assertEqual(self.probe("linux", PermissionError(13, "denied"), ["dev0"]),
                         (False, ["/proc/cpuinfo"]))

    def test_cpuinfo_decode_error(self):
        raw = b"vendor_id : AuthenticAMD\nflags : fpu svm hypervisor\n\xff"
        stream = io.TextIOWrapper(io.BytesIO(raw), encoding="ascii")
        self.assertEqual(self.probe("linux", stream, ["dev0"], WSL_RELEASE),
                         (False, ["/proc/cpuinfo"]))

    def test_not_linux_reads_nothing(self):
        for plat in ("win32", "darwin", "freebsd14"):
            self.assertEqual(self.probe(plat, AMD_GUEST, ["dev0"], WSL_RELEASE),
                             (False, []))


class LiberntHypervAmdAccelTests(unittest.TestCase):
    def run_case(self, accel, os_name, arch, cputype, probe_result):
        calls = []

        def probe():
            calls.append(1)
            return probe_result

        new_accel, msg = AV.libernt_hyperv_amd_accel(accel, os_name, arch,
                                                     cputype, probe=probe)
        return new_accel, msg, len(calls)

    def test_falls_back_to_tcg(self):
        for arch in ("", "x86_64"):
            accel, msg, calls = self.run_case("kvm", "libernt", arch, "", True)
            self.assertEqual(accel, "tcg")
            self.assertIn("using TCG", msg)
            self.assertEqual(calls, 1)

    def test_explicit_cpu_type_keeps_kvm_with_warning(self):
        accel, msg, calls = self.run_case("kvm", "libernt", "", "host", True)
        self.assertEqual(accel, "kvm")
        self.assertIn("keeping KVM", msg)
        self.assertEqual(calls, 1)

    def test_host_not_affected_keeps_kvm(self):
        self.assertEqual(self.run_case("kvm", "libernt", "", "", False),
                         ("kvm", None, 1))

    def test_out_of_scope_never_probes(self):
        for accel, os_name, arch in (("tcg", "libernt", ""),
                                     ("whpx", "libernt", ""),
                                     ("hvf", "libernt", ""),
                                     ("kvm", "freebsd", ""),
                                     ("kvm", "reactos", "i386"),
                                     ("kvm", "libernt", "aarch64")):
            self.assertEqual(self.run_case(accel, os_name, arch, "", True),
                             (accel, None, 0))

    def test_default_probe_is_host_is_amd_hyperv_guest(self):
        for detected, want in ((True, "tcg"), (False, "kvm")):
            with mock.patch.object(AV, "host_is_amd_hyperv_guest",
                                   return_value=detected) as probe:
                accel, _msg = AV.libernt_hyperv_amd_accel("kvm", "libernt", "", "")
            self.assertEqual(accel, want)
            probe.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
