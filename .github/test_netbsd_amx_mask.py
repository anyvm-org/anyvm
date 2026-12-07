import importlib.util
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

QEMU = "/q/qemu-system-x86_64"
AFFECTED = ("8.0", "8.1", "8.2", "9.0", "9.1", "9.2", "9.3", "9.4", "10.0",
            "10.1")


class NetbsdAmxMaskTests(unittest.TestCase):
    def mask(self, os_name, release, ver):
        """Returns (netbsd_amx_mask() result, QEMU binaries it probed)."""
        probed = []

        def fake_version(qemu_bin):
            probed.append(qemu_bin)
            return ver

        with mock.patch.object(AV, "qemu_version", fake_version):
            return AV.netbsd_amx_mask(os_name, release, QEMU), probed

    def test_affected_releases_are_masked(self):
        self.assertEqual(AV.NETBSD_AMX_XSAVE_RELEASES, AFFECTED)
        for rel in AFFECTED:
            with self.subTest(rel=rel):
                self.assertEqual(self.mask("netbsd", rel, (8, 2)),
                                 (",-amx-tile", [QEMU]))

    def test_qemu_7_0_is_the_floor(self):
        self.assertEqual(self.mask("netbsd", "10.1", (7, 0))[0], ",-amx-tile")
        self.assertEqual(self.mask("netbsd", "10.1", (6, 2))[0], "")

    def test_unknown_qemu_version_is_not_masked(self):
        self.assertEqual(self.mask("netbsd", "10.1", None), ("", [QEMU]))

    def test_fixed_releases_do_not_probe(self):
        for rel in ("9.5", "10.2", "11.0", "11.1", "12.0", "10.1-aarch64",
                    "10.1,-amx-tile=on", " 10.1", ""):
            with self.subTest(rel=rel):
                self.assertEqual(self.mask("netbsd", rel, (8, 2)), ("", []))

    def test_other_guests_do_not_probe(self):
        for os_name in ("freebsd", "openbsd", "dragonflybsd", ""):
            with self.subTest(os_name=os_name):
                self.assertEqual(self.mask(os_name, "10.1", (8, 2)), ("", []))


if __name__ == "__main__":
    unittest.main()
