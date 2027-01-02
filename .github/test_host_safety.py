"""Copy-back, downloads and the ssh setup must not damage files of the user."""
import errno
import functools
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import weakref
from unittest import mock

ANYVM = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "anyvm.py")
spec = importlib.util.spec_from_file_location("anyvm_host_safety", ANYVM)
anyvm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(anyvm)


def host_tars():
    """Every tar on this host (on Windows GNU tar and bsdtar can both be
    there) and None for the built-in tarfile path."""
    found = [shutil.which("tar")]
    if os.name == "nt":
        found.append(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                  "System32", "tar.exe"))
    # GNU tar on Windows unescapes "\5" in -C, so a temp directory can be
    # unreachable for it whatever anyvm does; leave that one out.
    return [t for t in dict.fromkeys(found) if t and os.path.isfile(t)
            and not (os.name == "nt" and "Git" in t)] + [None]


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


class Chunks(object):
    """reader.read() that returns the given pieces one by one."""
    def __init__(self, *pieces):
        self.pieces = list(pieces)

    def read(self, n):
        if not self.pieces:
            return b""
        piece = self.pieces.pop(0)
        if len(piece) > n:
            self.pieces.insert(0, piece[n:])
        return piece[:n]


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="anyvm-safety-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        quiet = mock.patch.object(anyvm, "log")
        self.log = quiet.start()
        self.addCleanup(quiet.stop)

    def path(self, *names):
        return os.path.join(self.dir, *names)

    def write(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()


class ReplaceFileTest(TempDirCase):
    def test_failed_copy_keeps_the_host_file(self):
        dst = self.write("main.c", b"local")
        with self.assertRaises(OSError):
            anyvm._replace_file(self.path("gone"), dst)
        self.assertEqual(self.read("main.c"), b"local")
        self.assertEqual(os.listdir(self.dir), ["main.c"])

    def test_copy_cut_short_keeps_the_host_file(self):
        src, dst = self.write("new", b"guest"), self.write("main.c", b"local")

        def cut(_src, target, **_kwargs):
            with open(target, "wb") as f:
                f.write(b"gu")
            raise OSError("connection lost")

        with mock.patch.object(anyvm.shutil, "copy2", side_effect=cut):
            with self.assertRaises(OSError):
                anyvm._replace_file(src, dst)
        self.assertEqual(self.read("main.c"), b"local")
        self.assertEqual(sorted(os.listdir(self.dir)), ["main.c", "new"])

    def test_failed_rename_keeps_the_host_file(self):
        src, dst = self.write("new", b"guest"), self.write("main.c", b"local")
        with mock.patch.object(anyvm.os, "replace", side_effect=OSError("in use")), \
                self.assertRaises(OSError):
            anyvm._replace_file(src, dst)
        self.assertEqual(self.read("main.c"), b"local")
        self.assertEqual(sorted(os.listdir(self.dir)), ["main.c", "new"])

    def test_replaces_a_read_only_file(self):
        src, dst = self.write("new", b"guest"), self.write("pack.idx", b"local")
        os.chmod(dst, 0o444)
        anyvm._replace_file(src, dst)
        self.assertEqual(self.read("pack.idx"), b"guest")


class TarPullTest(TempDirCase):
    def each_tar(self, check):
        for index, tar in enumerate(host_tars()):
            dest = self.path("dest{}".format(index))
            os.mkdir(dest)
            with self.subTest(tar=tar), \
                    mock.patch.object(anyvm, "find_host_tar", return_value=tar):
                check(dest)

    def fake_ssh(self, data, rc):
        name = self.write("stream.tar", data)
        return [sys.executable, "-c",
                "import sys; sys.stdout.buffer.write(open({!r}, 'rb').read()); "
                "sys.stdout.flush(); sys.exit({})".format(name, rc)]

    def test_cut_between_two_entries_is_a_failure(self):
        data = archive([("./a", b"1"), ("./b", b"2")])
        self.each_tar(lambda dest: self.assertFalse(
            anyvm._extract_from_reader(Chunks(data[:1024]), dest)))

    def test_entries_of_every_kind_arrive(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for name, kind, size, data in (
                    ("./sub", tarfile.DIRTYPE, 0, b""), ("./sub/a", tarfile.REGTYPE, 1, b"a"),
                    ("./hard", tarfile.LNKTYPE, 0, b""), ("./" + "n" * 150, tarfile.REGTYPE, 2, b"nn"),
                    ("./last", tarfile.REGTYPE, 5, b"after")):
                info = tarfile.TarInfo(name)
                info.type, info.size, info.mode = kind, size, 0o755
                if kind == tarfile.LNKTYPE:
                    info.linkname = "./sub/a"
                tf.addfile(info, io.BytesIO(data))

        def check(dest):
            self.assertTrue(anyvm._extract_from_reader(Chunks(out.getvalue()), dest))
            for name, data in (("sub/a", b"a"), ("hard", b"a"), ("n" * 150, b"nn"), ("last", b"after")):
                with open(os.path.join(dest, name), "rb") as f:
                    self.assertEqual(f.read(), data)

        self.each_tar(check)

    def test_exclude_arguments_for_each_tar(self):
        plain = ["--exclude=./a/b", "--exclude=./a/b/*", "--exclude=a/b", "--exclude=a/b/*"]
        for version, expected in (
                (b"tar (GNU tar) 1.35", ["--anchored"] + plain),
                (b"bsdtar 3.8.9 - libarchive", ["--exclude=^a/b", "--exclude=^a/b/*"]),
                (b"tar (busybox) 1.36.1", plain), (OSError("no --version"), plain)):
            with self.subTest(version=version), \
                    mock.patch.object(anyvm.subprocess, "check_output", side_effect=[version]):
                self.assertEqual(anyvm._tar_exclude_args("tar", ["./a//b/", "", "/"]), expected)

    def test_exclude_patterns_reach_tar_as_they_are(self):
        # Git for Windows expands an argument like "./.git/*" before its tar
        # sees it when such files exist in the current directory.
        for name in ("HEAD", "config"):
            os.makedirs(self.path(".git"), exist_ok=True)
            self.write(os.path.join(".git", name), b"")
        data = archive([("./.git/config", b""), ("./out.bin", b""), ("./sub/.git/config", b"")])
        git_tar = r"C:\Program Files\Git\usr\bin\tar.exe"
        for tar in host_tars()[:-1] + [git_tar] * os.path.isfile(git_tar):
            with self.subTest(tar=tar):
                p = subprocess.run([tar, "-tf", "-"] + anyvm._tar_exclude_args(tar, [".git"]),
                                   input=data, stdout=subprocess.PIPE, cwd=self.dir)
                self.assertEqual((p.returncode, p.stdout.split()),
                                 (0, [b"./out.bin", b"./sub/.git/config"]))

    def test_ssh_status_that_means_a_cut_stream(self):
        self.assertEqual([rc for rc in (-9, 0, 1, 2, 127, 128, 137, 255) if anyvm._ssh_failed(rc)],
                         [-9, 128, 137, 255])

    def test_push_leaves_out_only_the_named_path(self):
        for name in ("keep.txt", os.path.join("sub", "keep.txt"), os.path.join("cache", "x")):
            os.makedirs(os.path.dirname(self.path("share", name)), exist_ok=True)
            self.write(os.path.join("share", name), b"x")

        def check(dest):
            sent = io.BytesIO()
            sent.sendall = sent.write
            anyvm._write_archive_to(sent, self.path("share"), ["./keep.txt", "cache"])
            with tarfile.open(fileobj=io.BytesIO(sent.getvalue())) as tf:
                self.assertEqual([os.path.basename(os.path.dirname(m.name)) for m in tf
                                  if m.isfile()], ["sub"])

        self.each_tar(check)

    def test_excluding_the_whole_directory_shares_nothing(self):
        os.makedirs(self.path("share", "sub"))
        self.write(os.path.join("share", "sub", "a"), b"x")
        data = archive([("./a", b"x"), ("b", b"x")])

        def check(dest):
            sent = io.BytesIO()
            sent.sendall = sent.write
            anyvm._write_archive_to(sent, self.path("share"), ["."])
            with tarfile.open(fileobj=io.BytesIO(sent.getvalue())) as tf:
                self.assertEqual(tf.getnames(), [])
            self.assertTrue(anyvm._extract_from_reader(Chunks(data), dest, ["."]))
            self.assertEqual(os.listdir(dest), [])

        self.each_tar(check)

    def test_zero_filled_file_does_not_end_the_archive(self):
        data = archive([("./zeros.bin", b"\0" * 1024), ("./after.txt", b"ok")])

        def check(dest):
            self.assertTrue(anyvm._extract_from_reader(
                Chunks(data[:1536], data[1536:]), dest))
            self.assertEqual(sorted(os.listdir(dest)), ["after.txt", "zeros.bin"])

        self.each_tar(check)

    def test_pump_still_stops_at_the_end_marker(self):
        # busybox pads less than a record; the reader would block after it.
        tar = host_tars()[0]
        if not tar:
            self.skipTest("no host tar")
        body = archive([("./a.txt", b"a")])[:1024]

        class Endless(Chunks):
            def read(self, n):
                if not self.pieces:
                    raise AssertionError("read past the end of the archive")
                return Chunks.read(self, n)

        dest = self.path("dest")
        os.mkdir(dest)
        self.assertTrue(anyvm._host_tar_extract_pump(
            tar, Endless(body, b"\0" * 1024), dest))
        self.assertEqual(os.listdir(dest), ["a.txt"])

    def test_garbage_is_a_failure(self):
        self.each_tar(lambda dest: self.assertFalse(
            anyvm._extract_from_reader(Chunks(b"cd: no such directory\n" * 100), dest)))

    def test_killed_guest_tar_is_a_failure(self):
        # A shell reports a command that signal 9 ended as 137.
        data = archive([("./a", b"1"), ("./b", b"2")])[:1024]
        self.each_tar(lambda dest: self.assertFalse(
            anyvm._tar_pull_ssh(self.fake_ssh(data, 137), dest, "/work")))

    def test_directory_size_field_is_not_file_data(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            info = tarfile.TarInfo("./sub")
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.size = 512
            tf.addfile(info)
            info = tarfile.TarInfo("./sub/a.txt")
            info.size = 1
            tf.addfile(info, io.BytesIO(b"a"))

        def check(dest):
            self.assertTrue(anyvm._extract_from_reader(Chunks(out.getvalue()), dest))
            self.assertEqual(os.listdir(os.path.join(dest, "sub")), ["a.txt"])

        self.each_tar(check)

    def test_lost_connection_is_a_failure(self):
        whole = archive([("./a", b"x" * 512), ("./b", b"x" * 512), ("./c", b"x" * 512)])
        for data in (b"", whole[:2048]):
            for index, tar in enumerate(host_tars()):
                dest = self.path("lost{}-{}".format(len(data), index))
                os.mkdir(dest)
                with self.subTest(tar=tar, received=len(data)), \
                        mock.patch.object(anyvm, "find_host_tar", return_value=tar):
                    self.assertFalse(anyvm._tar_pull_ssh(self.fake_ssh(data, 255), dest, "/work"))

    def test_guest_tar_warning_is_not_a_failure(self):
        ssh = self.fake_ssh(archive([("./a", b"x")]), 1)

        def check(dest):
            self.assertTrue(anyvm._tar_pull_ssh(ssh, dest, "/work"))
            self.assertEqual(os.listdir(dest), ["a"])

        self.each_tar(check)

    def test_excluded_host_files_are_not_overwritten(self):
        data = archive([("./keep.txt", b"old"), ("./cache/x", b"old"),
                        ("./sub/keep.txt", b"new"), ("./other.txt", b"new")])
        excludes = ["keep.txt", "cache"]
        for transport in ("ssh", "telnet", "tcp"):
            for index, tar in enumerate(host_tars()):
                dest = self.path("{}{}".format(transport, index))
                os.makedirs(os.path.join(dest, "cache"))
                for name in ("keep.txt", os.path.join("cache", "x")):
                    with open(os.path.join(dest, name), "wb") as f:
                        f.write(b"local")
                config = {"transport": transport, "os": "freebsd", "sshport": "1"}
                with self.subTest(transport=transport, tar=tar), \
                        mock.patch.object(anyvm, "find_host_tar", return_value=tar), \
                        mock.patch.object(anyvm.socket, "create_connection"), \
                        mock.patch.object(anyvm.time, "sleep"), \
                        mock.patch.object(anyvm, "_telnet_eat_iac"), \
                        mock.patch.object(anyvm, "_StreamTarReader",
                                          return_value=Chunks(data)):
                    anyvm.sync_tar_pull(config, self.fake_ssh(data, 0), dest, "/work",
                                        excludes=excludes)
                    found = {}
                    for root, _, names in os.walk(dest):
                        for name in names:
                            full = os.path.join(root, name)
                            with open(full, "rb") as f:
                                found[os.path.relpath(full, dest).replace(os.sep, "/")] = f.read()
                    self.assertEqual(found, {"keep.txt": b"local", "cache/x": b"local",
                                             "sub/keep.txt": b"new", "other.txt": b"new"})


class Server(http.server.BaseHTTPRequestHandler):
    body = b"abcd"
    sent = b"abcd"
    length = True
    status = 200

    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()

    def do_GET(self):
        self.send_response(self.status)
        if self.length:
            self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.sent)


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Ranges(Server):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def do_GET(self):
        ranged = self.headers.get("Range")
        if ranged and self.broken:
            self.send_error(500)
        else:
            self.status = 206 if ranged else 200
            Server.do_GET(self)


class DownloadTest(TempDirCase):
    def serve(self, **attributes):
        handler = type("Handler", (Server,), attributes)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:{}/image".format(server.server_address[1])

    def download(self, url):
        with mock.patch.object(anyvm.time, "sleep"):
            return anyvm.download_file(url, self.path("image"))

    def test_complete_file(self):
        self.assertTrue(self.download(self.serve()))
        self.assertEqual(self.read("image"), b"abcd")
        self.assertEqual(os.listdir(self.dir), ["image"])

    def test_file_of_unknown_length(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        for body, progress in ((b"", "0.0 MB"), (b"abcd", "100% (0.0/0.0 MB)")):
            url = self.serve(body=body, length=bool(body))
            with self.subTest(length=len(body)), \
                    mock.patch.object(sys, "stdout", Terminal()) as out:
                self.assertTrue(self.download(url))
                self.assertEqual(self.read("image"), b"abcd")
                self.assertIn(progress, out.getvalue())

    def test_download_without_progress(self):
        for ranges, broken in ((False, False), (True, False), (True, True)):
            url = self.serve(**(dict(vars(Ranges), broken=broken) if ranges else {}))
            lines = ["Downloading " + url] + ["Falling back to single-thread download..."] * broken
            for progress in (False, True):
                self.log.reset_mock()
                with self.subTest(ranges=ranges, broken=broken, progress=progress), \
                        mock.patch.object(anyvm.time, "sleep"), \
                        mock.patch.object(sys, "stdout", Terminal()) as out:
                    self.assertTrue(anyvm.download_file(url, self.path("image"), progress=progress))
                    self.assertEqual(self.read("image"), b"abcd")
                    self.assertEqual("100%" in out.getvalue(), progress)
                    self.assertEqual(bool(out.getvalue()), progress)
                    self.assertEqual(self.log.mock_calls, [mock.call(line) for line in lines])

    def test_failed_download_without_progress(self):
        for served in ({"status": 404}, {"sent": b"ab"}):
            url = self.serve(**served)
            for progress in (False, True):
                with self.subTest(served=served, progress=progress), \
                        mock.patch.object(anyvm.time, "sleep"), \
                        mock.patch.object(sys, "stdout", Terminal()) as out:
                    self.assertFalse(anyvm.download_file(url, self.path("image"), progress=progress))
                    self.assertEqual(bool(out.getvalue()), progress)
                    self.assertEqual(os.listdir(self.dir), [])

    def test_missing_files_are_fetched_together(self):
        together = threading.Barrier(3)
        asked = []

        class Slow(Server):
            def do_GET(self):
                asked.append(self.path)
                if self.path == "/image-absent":
                    return self.send_error(404)
                if self.path != "/image-c" or asked.count(self.path) > 1:  # the first one is the check
                    together.wait(5)  # answers only when all three are on their way
                Server.do_GET(self)

        url = self.serve(do_GET=Slow.do_GET)
        self.write("there", b"old")
        with mock.patch.object(anyvm.time, "sleep"):
            anyvm.fetch_together([(url + "-" + n, self.path(n), n in ("c", "absent"))
                                  for n in ("a", "b", "c", "absent", "there")])()
        self.assertEqual({n: self.read(n) for n in os.listdir(self.dir)},
                         {"a": b"abcd", "b": b"abcd", "c": b"abcd", "there": b"old"})
        self.assertEqual(sorted(asked), ["/image-a", "/image-absent", "/image-b", "/image-c", "/image-c"])
        self.assertEqual(sorted(call[0][0] for call in self.log.call_args_list),
                         ["Downloading " + url + "-" + n for n in "abc"])

    def test_fetched_file_gets_its_name_at_the_end(self):
        def download(url, dest, debug=False, progress=True):
            with open(dest, "wb") as f:
                f.write(b"ours")
            done.set()

        for theirs in (None, b"theirs"):
            done = threading.Event()
            with self.subTest(theirs=theirs), mock.patch.object(anyvm, "download_file", download):
                finish = anyvm.fetch_together([("http://host/key", self.path("key"), False)])
                self.assertTrue(done.wait(5))
                self.assertFalse(os.path.exists(self.path("key")))
                if theirs:  # another run was faster, its ssh uses the file now
                    self.write("key", theirs)
                finish()
                self.assertEqual((self.read("key"), os.listdir(self.dir)), (theirs or b"ours", ["key"]))
                os.remove(self.path("key"))

    def test_fetched_file_that_cannot_get_its_name_is_missing(self):
        finish = anyvm.fetch_together([(self.serve(), self.path("key"), False)])
        with mock.patch.object(anyvm, "publish_image", side_effect=PermissionError("in use")):
            finish()
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.log.call_args, mock.call("Could not save {}: in use".format(self.path("key"))))

    def test_error_in_a_fetch_reaches_the_caller(self):
        with mock.patch.object(anyvm, "download_file", side_effect=RuntimeError("can't start new thread")):
            finish = anyvm.fetch_together([("http://host/x", self.path("x"), False)])
            with self.assertRaisesRegex(RuntimeError, "new thread"):
                finish()

    def test_end_of_the_run_does_not_wait_for_a_fetch(self):
        daemon = []
        with mock.patch.object(anyvm, "download_file",
                               lambda *args, **kwargs: daemon.append(threading.current_thread().daemon)):
            anyvm.fetch_together([("http://host/x", self.path("x"), False)])()
        self.assertEqual(daemon, [True])

    def test_log_line_is_one_write(self):
        self.doCleanups()  # the real log()
        for tty in (False, True):
            with self.subTest(debug=True, tty=tty), mock.patch.object(sys, "stdout") as out:
                out.isatty.return_value = tty
                anyvm.debuglog(True, "one\ntwo")
                self.assertEqual(out.write.call_count, 1)
                self.assertTrue(out.write.call_args[0][0].endswith("] one\r\ntwo\r\n" if tty else "] one\ntwo\n"))
        for tty in (False, True):
            with self.subTest(tty=tty), mock.patch.object(sys, "stdout") as out:
                out.isatty.return_value = tty
                anyvm.log("one\ntwo")
                self.assertEqual(out.write.call_count, 1)
                text = out.write.call_args[0][0]
                self.assertEqual(text.startswith("\r\x1b[K["), tty)
                self.assertTrue(text.endswith("] one\r\ntwo\r\n" if tty else "] one\ntwo\n"))

    def test_empty_part_is_not_accepted(self):
        self.write("image", b"first")
        url = self.serve(body=b"", sent=b"", length=False)
        with mock.patch.object(anyvm.time, "sleep"):
            self.assertFalse(anyvm.append_url_to_file(url, self.path("image")))
        self.assertEqual(self.read("image"), b"first")

    def test_short_file_is_not_published(self):
        for length in (True, False):
            with self.subTest(content_length=length):
                self.assertFalse(self.download(self.serve(sent=b"ab", length=length)))
                self.assertEqual(os.listdir(self.dir), [])

    def test_failed_download_keeps_the_old_file(self):
        self.write("image", b"previous")
        self.assertFalse(self.download(self.serve(sent=b"ab")))
        self.assertEqual(self.read("image"), b"previous")

    def test_every_request_has_a_timeout(self):
        seen = []

        def urlopen(request, *args, **kwargs):
            seen.append(kwargs.get("timeout"))
            raise OSError("stop")

        with mock.patch.object(anyvm, "urlopen", side_effect=urlopen), \
                mock.patch.object(anyvm.time, "sleep"):
            self.assertFalse(anyvm.download_file("http://host/x", self.path("x")))
            self.assertFalse(anyvm.download_file_multithread("http://host/x", self.path("x"), 4, False))
            self.assertFalse(anyvm.append_url_to_file("http://host/x", self.path("y")))
            anyvm.fetch_url_content("http://host/x")
        self.assertTrue(seen)
        self.assertEqual(set(seen), {60})

    def test_two_downloads_do_not_share_a_partial_file(self):
        first, second = (anyvm.partial_path(self.path("x")) for _ in range(2))
        self.assertNotEqual(first, second)
        self.assertEqual(os.path.dirname(first), self.dir)

    def test_firmware_with_a_long_name_can_be_downloaded(self):
        def download(url, dest, debug):
            self.assertLessEqual(len(os.path.basename(anyvm.partial_path(dest))), 255)
            with open(self.path("downloaded"), "wb") as f:
                f.write(b"firmware")
            return True

        with mock.patch.object(anyvm, "download_file", side_effect=download), \
                mock.patch.object(anyvm.os, "getpid", return_value=1234567), \
                mock.patch.object(anyvm.os, "replace"), \
                mock.patch.object(anyvm.os.path, "getsize", return_value=8):
            path = anyvm.fetch_firmware_url("http://x/" + "a" * 206 + ".fd", self.dir, "ubuntu-custom")
        self.assertTrue(path.endswith("a.fd"))

    def test_firmware_that_cannot_be_downloaded_stops_the_run(self):
        url = self.serve(sent=b"")
        with mock.patch.object(anyvm.time, "sleep"), self.assertRaises(SystemExit):
            anyvm.fetch_firmware_url(url, self.dir, "vm")
        self.assertEqual(os.listdir(self.dir), [])

    def test_partial_file_of_another_image_with_a_long_name_is_kept(self):
        name = "a" * 200
        ours = name + "-bios.part.1-0123abcd"
        with mock.patch.object(anyvm.os, "listdir", return_value=[name + ".part.1-0123abcd", ours]), \
                mock.patch.object(anyvm.os, "stat", return_value=mock.Mock(st_mtime=1, st_ctime=1)), \
                mock.patch.object(anyvm.os, "remove") as remove:
            anyvm.partial_path(name + "-bios")
        self.assertEqual(remove.call_args_list, [mock.call(ours)])

    def test_partial_files_of_killed_runs_are_removed_after_a_day(self):
        tomorrow = time.time() + 25 * 3600
        kept = ["x.part.2-0123abcd", "x.part.backup", "xy.part.1-0123abcd"]
        # A download to a partial name has a partial file of its own.
        for name in kept + ["x.part.1-0123abcd", "x.part.1-0123abcd.part.1-89abcdef"]:
            self.write(name, b"")
        os.utime(self.path(kept[0]), (tomorrow, tomorrow))
        with mock.patch.object(anyvm.time, "time", return_value=tomorrow):
            anyvm.partial_path(self.path("x"))
        self.assertEqual(sorted(os.listdir(self.dir)), kept)

    def test_new_partial_file_with_the_time_of_an_old_image_is_kept(self):
        # copy2 and zstd give a copy the time of its source.
        os.utime(self.write("x.part.1-0123abcd", b""), (1, 1))
        anyvm.partial_path(self.path("x"))
        self.assertEqual(os.listdir(self.dir), ["x.part.1-0123abcd"])

    def test_interrupted_run_leaves_no_partial_file(self):
        p = subprocess.run([sys.executable, "-B", "-c", (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('anyvm', sys.argv[1])\n"
            "anyvm = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(anyvm)\n"
            "open(anyvm.partial_path(sys.argv[2]), 'w').close()\n"
            "raise KeyboardInterrupt()\n"), anyvm.__file__, self.path("x")],
            stderr=subprocess.PIPE, timeout=60)
        self.assertIn(b"KeyboardInterrupt", p.stderr)
        self.assertEqual(os.listdir(self.dir), [])

    def test_multithread_download_leaves_no_partial_file(self):
        class Ranges(Server):
            def do_GET(self):
                self.send_response(206)
                self.end_headers()
                self.wfile.write(self.sent if "=0-" in self.headers["Range"] else b"")

        for sent, expected in ((b"abcd", True), (b"ab", False)):
            with self.subTest(sent=sent), mock.patch.object(anyvm.time, "sleep"):
                url = self.serve(do_GET=Ranges.do_GET, sent=sent)
                self.assertIs(anyvm.download_file_multithread(
                    url, self.path("image"), 4, False), expected)
                self.assertEqual(os.listdir(self.dir), ["image"] if expected else [])
                if expected:
                    os.remove(self.path("image"))

    def test_failed_multithread_download_leaves_no_partial_file(self):
        class Ranges(Server):
            def do_GET(self):
                self.send_response(206)
                self.end_headers()
                self.wfile.write(self.sent)

        with mock.patch.object(anyvm.time, "sleep"), \
                mock.patch.object(anyvm.os, "replace", side_effect=PermissionError("in use")):
            self.assertFalse(anyvm.download_file_multithread(
                self.serve(do_GET=Ranges.do_GET), self.path("image"), 4, False))
        self.assertEqual(os.listdir(self.dir), [])

    def test_resumed_part_that_starts_over_is_not_appended_twice(self):
        answers = [b"ab", b"abcd"]

        class Restarting(Server):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(answers.pop(0))

        url = self.serve(do_HEAD=Restarting.do_HEAD, do_GET=Restarting.do_GET)
        self.write("image", b"first")
        with mock.patch.object(anyvm.time, "sleep"):
            self.assertTrue(anyvm.append_url_to_file(url, self.path("image")))
        self.assertEqual(self.read("image"), b"firstabcd")

    def test_part_that_stops_with_an_error_is_not_accepted(self):
        class Response(object):
            headers = {}

            def __init__(self):
                self.left = [b"ab"]

            def getcode(self):
                return 200

            def read(self, size=-1):
                if self.left:
                    return self.left.pop()
                raise OSError("timed out")

            def close(self):
                pass

        self.write("image", b"first")
        with mock.patch.object(anyvm, "get_remote_file_info", return_value=(0, False)), \
                mock.patch.object(anyvm, "urlopen", side_effect=lambda *a, **k: Response()), \
                mock.patch.object(anyvm.time, "sleep"):
            self.assertFalse(anyvm.append_url_to_file("http://x/part", self.path("image")))
        self.assertEqual(self.read("image"), b"first")

    def test_empty_answer_does_not_replace_a_file(self):
        class Empty(Server):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.write("image", b"previous")
        for attributes in (dict(do_GET=Empty.do_GET), dict(body=b"", sent=b"", length=False)):
            with self.subTest(attributes=attributes), mock.patch.object(anyvm.time, "sleep"):
                self.assertFalse(anyvm.download_file(self.serve(**attributes), self.path("image")))
                self.assertEqual(self.read("image"), b"previous")

    def test_part_continues_where_it_stopped(self):
        asked = []

        class Resume(Server):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self):
                asked.append(self.headers["Range"])
                self.send_response(206 if asked[-1] else 200)
                self.end_headers()
                self.wfile.write(b"cd" if asked[-1] else b"ab")

        self.write("image", b"first")
        url = self.serve(do_HEAD=Resume.do_HEAD, do_GET=Resume.do_GET)
        with mock.patch.object(anyvm.time, "sleep"):
            self.assertTrue(anyvm.append_url_to_file(url, self.path("image")))
        self.assertEqual((self.read("image"), asked), (b"firstabcd", [None, "bytes=2-"]))

    def test_ranges_are_put_together(self):
        body = b"a" * 8 * 1024 * 1024 + b"b" * 8 * 1024 * 1024
        ranges = []

        class Ranges(Server):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()

            def do_GET(self):
                first, last = self.headers["Range"].split("=")[1].split("-")
                ranges.append((int(first), int(last)))
                self.send_response(206)
                self.end_headers()
                data = body[int(first):int(last) + 1]
                # The first answer to the second half stops early.
                self.wfile.write(data[:1000] if ranges.count((8388608, 16777215)) == 1
                                 and int(first) == 8388608 else data)

        url = self.serve(do_HEAD=Ranges.do_HEAD, do_GET=Ranges.do_GET)
        with mock.patch.object(anyvm.time, "sleep"):
            self.assertTrue(anyvm.download_file(url, self.path("image")))
        self.assertEqual(sorted(ranges), [(0, 8388607), (8388608, 16777215), (8389608, 16777215)])
        self.assertTrue(self.read("image") == body)
        self.assertEqual(os.listdir(self.dir), ["image"])

    def test_missing_file_is_asked_for_once(self):
        asked = []

        class Missing(Server):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(404)
                self.end_headers()

        self.assertFalse(anyvm.download_file(self.serve(do_GET=Missing.do_GET), self.path("x")))
        self.assertEqual((len(asked), os.listdir(self.dir)), (1, []))

    def test_copy_cut_short_does_not_appear(self):
        src = self.write("cached", b"image")

        def cut(_src, target):
            with open(target, "wb") as f:
                f.write(b"im")
            raise KeyboardInterrupt()

        with mock.patch.object(anyvm.shutil, "copy2", side_effect=cut):
            with self.assertRaises(KeyboardInterrupt):
                anyvm.copy_complete(src, self.path("image"))
        self.assertEqual(os.listdir(self.dir), ["cached"])
        anyvm.copy_complete(src, self.path("image"))
        self.assertEqual(self.read("image"), b"image")

    def test_image_made_at_the_last_moment_is_kept(self):
        real = os.link

        def link(part, dest):
            self.write("image", b"disk of a running VM")
            real(part, dest)

        with mock.patch.object(anyvm.os, "link", side_effect=link):
            anyvm.publish_image(self.write("part", b"image"), self.path("image"))
        self.assertEqual(self.read("image"), b"disk of a running VM")
        self.assertEqual(os.listdir(self.dir), ["image"])

    def test_image_replaces_a_symlink_that_leads_nowhere(self):
        try:
            os.symlink("gone", self.path("image"))
        except OSError:
            self.skipTest("no symlinks here")
        anyvm.publish_image(self.write("part", b"image"), self.path("image"))
        self.assertEqual(self.read("image"), b"image")

    def test_image_is_published_without_hard_links(self):
        with mock.patch.object(anyvm.os, "link", side_effect=OSError("not supported")):
            for data in (b"first", b"second"):
                anyvm.publish_image(self.write("part", data), self.path("image"))
                self.assertEqual(self.read("image"), b"first")
                self.assertEqual(os.listdir(self.dir), ["image"])

    def test_what_is_no_image_in_its_place_is_an_error(self):
        os.mkdir(self.path("image"))
        with self.assertRaises(OSError):
            anyvm.publish_image(self.write("part", b"image"), self.path("image"))
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.path("fifo"))
            with self.assertRaises(OSError):
                anyvm.publish_image(self.path("part"), self.path("fifo"))
            self.assertFalse(os.path.isfile(self.path("fifo")))

    def test_image_that_cannot_be_checked_is_not_replaced(self):
        part = self.write("part", b"image")
        image = self.write("image", b"disk of a running VM")
        with mock.patch.object(anyvm.os, "stat", side_effect=OSError(errno.EIO, "I/O error")), \
                self.assertRaises(OSError):
            anyvm.publish_image(part, image)
        self.assertEqual(self.read("image"), b"disk of a running VM")

    def test_image_another_run_made_meanwhile_is_kept(self):
        self.write("image", b"disk of a running VM")
        anyvm.copy_complete(self.write("cached", b"image"), self.path("image"))
        self.assertEqual(self.read("image"), b"disk of a running VM")
        self.assertEqual(sorted(os.listdir(self.dir)), ["cached", "image"])


class Release(Server):
    """GitHub: /asset leads to a signed URL, which answers ranges until it
    expires. asked collects the ranges that each of the two got."""
    def do_HEAD(self):
        self.reply(b"")

    def do_GET(self):
        self.reply(None)

    def reply(self, data):
        name, _, key = self.path[1:].partition("?")
        body = self.assets.get(name)
        first, last = (self.headers["Range"] or "=0-0").split("=")[1].split("-")
        if data is None and self.headers["Range"]:
            self.asked.append((name, bool(key), int(first), int(last)))
        if body is None:
            return self.send_error(404)
        if not key:
            self.send_response(302)
            self.send_header("Location", "/{}?{}".format(name, self.keys[-1]))
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if key != self.keys[-1]:
            return self.send_error(403)
        if data is None:
            data = self.piece(body[int(first):int(last) + 1], int(first))
            if data is None:
                return self.send_error(500)
        self.send_response(206 if self.headers["Range"] else 200)
        self.send_header("Content-Length", str(len(data) if self.headers["Range"] else len(body)))
        self.send_header("Accept-Ranges", "bytes")
        if self.headers["Range"]:
            self.send_header("Content-Range", "bytes {}-{}/{}".format(first, last, len(body)))
        self.end_headers()
        self.wfile.write(data)

    def piece(self, data, first):
        return data


class ImageDownloadTest(TempDirCase):
    serve = DownloadTest.serve

    def serve_release(self, assets, **attributes):
        self.asked, self.keys = [], ["key"]
        url = self.serve(**dict(vars(Release), assets=assets, asked=self.asked, keys=self.keys,
                                **attributes))
        return url[:-len("image")]

    def setUp(self):
        TempDirCase.setUp(self)
        for target, name, value in ((anyvm, "RANGE_BYTES", 1000), (anyvm.time, "sleep", lambda s: None)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_image_that_is_refused_at_its_end(self):
        zstd = mock.Mock()
        zstd.stdin.close.side_effect = BrokenPipeError("broken pipe")
        zstd.wait.return_value = 0
        with mock.patch.object(anyvm.subprocess, "Popen", return_value=zstd), \
                mock.patch.object(anyvm, "stream_image", return_value=True), \
                mock.patch.object(anyvm, "fatal", side_effect=SystemExit), self.assertRaises(SystemExit):
            anyvm.unzstd_url("http://host/a.zst", self.path("image"))

    def wait_for(self, condition):
        for _ in range(1000):
            if condition():
                return
            threading.Event().wait(0.01)
        self.fail("waited 10 s")

    def compressed(self, data):
        return subprocess.run(["zstd", "-q", "-c"], input=data, stdout=subprocess.PIPE, check=True).stdout

    def split(self, data, size):
        return {"a.zst" + (".%d" % i if i else ""): data[i * size:(i + 1) * size]
                for i in range((len(data) + size - 1) // size)}

    def test_pieces_arrive_in_order(self):
        data = os.urandom(20500)

        def late(handler, piece, first):
            if first == 0:
                threading.Event().wait(0.3)
            return piece

        for body in (data, data[:1000], data[:1], data[:1001]):
            got = []
            with self.subTest(size=len(body)):
                url = self.serve_release({"a": body}, piece=late)
                self.assertTrue(anyvm.download_ranges(url + "a", len(body), got.append))
                self.assertEqual(b"".join(got), body)
                self.assertEqual(sorted(a[2:] for a in self.asked if a[1]),
                                 [(i, min(i + 1000, len(body)) - 1) for i in range(0, len(body), 1000)])

    def test_signed_url_is_used_until_it_expires(self):
        data = os.urandom(30000)
        got = []

        def write(piece):
            got.append(piece)
            if len(got) == 10:
                self.keys.append("new")

        url = self.serve_release({"a": data})
        self.assertTrue(anyvm.download_ranges(url + "a", len(data), write))
        self.assertEqual(b"".join(got), data)
        through_github = [a for a in self.asked if not a[1]]
        self.assertTrue(2 <= len(through_github) <= 12, through_github)

    def test_piece_continues_where_it_stopped(self):
        def short(handler, piece, first):
            return piece[:300] if first in (1000, 1300) else piece

        data, got = os.urandom(3000), []
        url = self.serve_release({"a": data}, piece=short)
        self.assertTrue(anyvm.download_ranges(url + "a", len(data), got.append))
        self.assertEqual(b"".join(got), data)
        self.assertEqual(sorted(a[2:] for a in self.asked if a[1]),
                         [(0, 999), (1000, 1999), (1300, 1999), (1600, 1999), (2000, 2999)])

    def test_slow_reader_does_not_fill_the_memory(self):
        ahead = []

        def write(piece):
            threading.Event().wait(0.05)
            ahead.append(max(a[2] for a in self.asked) // 1000 - len(ahead))

        url = self.serve_release({"a": bytes(40000)})
        self.assertTrue(anyvm.download_ranges(url + "a", 40000, write))
        self.assertEqual(len(ahead), 40)
        self.assertLess(max(ahead), anyvm.RANGES_AHEAD)

    def test_piece_that_cannot_be_downloaded(self):
        got = []
        url = self.serve_release({"a": bytes(20000)}, piece=lambda h, piece, first: piece if first != 5000 else None)
        self.assertFalse(anyvm.download_ranges(url + "a", 20000, got.append))
        self.assertEqual(len(b"".join(got)), 5000)
        self.assertEqual(sum(a[1:3] == (True, 5000) for a in self.asked), 5)

    def test_progress_of_the_pieces(self):
        for tty in (False, True):
            url = self.serve_release({"a": bytes(5000)})
            with self.subTest(tty=tty), mock.patch.object(sys, "stdout", Terminal()) as out:
                self.assertTrue(anyvm.download_ranges(url + "a", 5000, len, show_progress=tty))
                self.assertEqual("100%" in out.getvalue(), tty)
                self.assertEqual(out.getvalue().endswith("\n"), tty)

    def test_all_parts_of_an_image(self):
        data = os.urandom(5000)
        with mock.patch.object(anyvm, "IMAGE_PART_BYTES", 2500), \
                mock.patch.object(anyvm, "RANGE_BYTES", 700):
            for size in (5000, 4000, 2000):  # 5000: the second part has the full size, the third is a 404
                got = []
                with self.subTest(size=size):
                    url = self.serve_release(self.split(data[:size], 2500))
                    self.assertTrue(anyvm.stream_image(url + "a.zst", got.append))
                    self.assertEqual(b"".join(got), data[:size])

    def test_part_that_cannot_be_probed_or_downloaded(self):
        with mock.patch.object(anyvm, "IMAGE_PART_BYTES", 2500):
            url = self.serve_release(self.split(bytes(4000), 2500))
            with mock.patch.object(anyvm, "probe_url", return_value=None):
                self.assertFalse(anyvm.stream_image(url + "a.zst", len))
            with mock.patch.object(anyvm, "probe_url", return_value=True):
                self.assertTrue(anyvm.stream_image(url + "a.zst", len))
                url = self.serve_release(self.split(bytes(2500), 2500))
                self.assertFalse(anyvm.stream_image(url + "a.zst", len))

    def test_server_without_ranges_is_left_to_the_plain_download(self):
        got = []
        self.assertFalse(anyvm.stream_image(self.serve(), got.append))
        self.assertEqual(got, [])

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd")
    def test_image_unpacks_while_it_downloads(self):
        data = os.urandom(3000000)
        image = self.path("image")
        seen = []

        def last_one_waits(handler, piece, first):
            deadline = time.time() + 20
            while first + len(piece) == len(packed) and time.time() < deadline:
                if os.path.exists(image) and os.path.getsize(image) > 1000000:
                    seen.extend(os.listdir(self.dir))
                    break
                threading.Event().wait(0.05)
            return piece

        packed = self.compressed(data)
        url = self.serve_release({"a.zst": packed}, piece=last_one_waits)
        with mock.patch.object(anyvm, "RANGE_BYTES", 100000):
            self.assertTrue(anyvm.unzstd_url(url + "a.zst", image))
        self.assertEqual(seen, ["image"])
        self.assertTrue(self.read("image") == data)
        self.assertEqual(os.listdir(self.dir), ["image"])

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd")
    def test_image_that_does_not_arrive_completely(self):
        packed = self.compressed(os.urandom(50000))
        url = self.serve_release({"a.zst": packed},
                                 piece=lambda h, piece, first: piece if first < 20000 else None)
        self.assertFalse(anyvm.unzstd_url(url + "a.zst", self.path("image")))
        self.assertEqual(os.listdir(self.dir), [])
        self.assertIn("Falling back", self.log.call_args[0][0])

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd")
    def test_damaged_image_stops_the_run(self):
        packed = self.compressed(os.urandom(3000000))
        for body in (bytes(3000000), packed[:-1000], packed[:5000] + bytes(1000) + packed[6000:]):
            url = self.serve_release({"a.zst": body})
            with self.subTest(size=len(body)), mock.patch.object(anyvm, "RANGE_BYTES", 100000), \
                    mock.patch.object(anyvm, "fatal", side_effect=SystemExit) as fatal:
                with self.assertRaises(SystemExit):
                    anyvm.unzstd_url(url + "a.zst", self.path("image"))
                self.assertIn("zstd extraction failed", fatal.call_args[0][0])
                self.assertEqual(os.listdir(self.dir), [])

    def test_without_zstd_nothing_is_downloaded(self):
        url = self.serve_release({"a.zst": b"abcd"})
        with mock.patch.object(anyvm.subprocess, "Popen", side_effect=FileNotFoundError("zstd")):
            self.assertFalse(anyvm.unzstd_url(url + "a.zst", self.path("image")))
        self.assertEqual(self.asked, [])

    def test_interrupt_ends_zstd(self):
        for stream, wait in ((KeyboardInterrupt, [-9]), ([True], [KeyboardInterrupt, -9])):
            zstd = mock.Mock()
            zstd.wait.side_effect = wait
            self.write("image", b"half")
            with self.subTest(wait=wait), \
                    mock.patch.object(anyvm.subprocess, "Popen", return_value=zstd), \
                    mock.patch.object(anyvm, "stream_image", side_effect=stream), \
                    self.assertRaises(KeyboardInterrupt):
                anyvm.unzstd_url("http://host/a.zst", self.path("image"))
            zstd.kill.assert_called_once_with()
            self.assertEqual(zstd.wait.call_count, len(wait))
            self.assertEqual(os.listdir(self.dir), [])

    @unittest.skipUnless(shutil.which("zstd"), "needs zstd")
    def test_error_between_two_parts_is_no_end_of_the_image(self):
        # zstd accepts what it has: the first part is a complete frame.
        parts = [self.compressed(b"head"), self.compressed(b"tail")]
        url = self.serve_release({"a.zst": parts[0], "a.zst.1": parts[1]})
        with mock.patch.object(anyvm, "IMAGE_PART_BYTES", len(parts[0])):
            self.assertTrue(anyvm.unzstd_url(url + "a.zst", self.path("image")))
            self.assertEqual(self.read("image"), b"headtail")
            os.remove(self.path("image"))
            self.log.side_effect = [None, OSError("stdout is closed")]
            with self.assertRaises(OSError):
                anyvm.unzstd_url(url + "a.zst", self.path("image"))
        self.assertEqual(os.listdir(self.dir), [])

    def test_worker_that_cannot_log_ends_the_download(self):
        def debuglog(enabled, line):
            if line.startswith("piece"):
                raise OSError("stdout is closed")

        url = self.serve_release({"a": bytes(3000)}, piece=lambda h, piece, first: None)
        results = []
        with mock.patch.object(anyvm, "debuglog", debuglog), \
                mock.patch.object(threading, "excepthook", lambda args: None):
            t = threading.Thread(target=lambda: results.append(anyvm.download_ranges(url + "a", 3000, len)))
            t.daemon = True
            t.start()
            t.join(10)
        self.assertEqual(results, [False])

    def test_pieces_in_memory(self):
        class Piece(bytearray):  # one that can have a weakref
            def __init__(self):
                super().__init__()
                pieces.append(weakref.ref(self))

        def held(handler, piece, first):
            if handler.headers["Range"].startswith("bytes=1000-"):
                self.wait_for(lambda: len(pieces) > anyvm.RANGES_AHEAD)  # all that may be there beside it
                threading.Event().wait(0.2)
            most.append(len([p for p in pieces if p() is not None]))
            return piece

        pieces, most = [], []
        url = self.serve_release({"a": bytes(20000)}, piece=held)
        with mock.patch.object(anyvm, "bytearray", Piece, create=True):
            self.assertTrue(anyvm.download_ranges(url + "a", 20000, len))
        self.assertEqual((len(pieces), max(most)), (20, anyvm.RANGES_AHEAD))

    def test_no_request_after_the_end(self):
        gate = threading.Event()

        def held(handler, piece, first):
            if first:
                gate.wait(10)
            return piece

        def write(piece):
            self.wait_for(lambda: len([a for a in self.asked if a[1]]) >= 5)  # the fifth after the first is done
            raise OSError("disk full")

        url = self.serve_release({"a": bytes(20000)}, piece=held)
        before = set(threading.enumerate())
        patch = mock.patch.object(anyvm.time, "sleep")
        slept = patch.start()
        self.addCleanup(patch.stop)
        with self.assertRaises(OSError):
            anyvm.download_ranges(url + "a", 20000, write)
        asked = list(self.asked)
        workers = set(threading.enumerate()) - before
        gate.set()
        for t in workers:
            t.join(10)
        self.assertEqual(self.asked, asked)
        self.assertEqual(slept.call_count, 0)

    def test_whole_file_instead_of_a_piece(self):
        # It can also be a page of a proxy. Nothing of it is an image.
        def get(asked, codes, req, timeout):
            piece = req.get_header("Range")
            asked.append(piece)
            answer = io.BytesIO(bytes(1000))
            code = codes[piece == "bytes=1000-1999"]
            answer.getcode = lambda: code
            answer.geturl = lambda: req.full_url
            answer.headers = {}
            return answer

        for size, codes, pieces in ((1000, [200], 0), (2000, [200, 200], 0), (2000, [206, 200], 1)):
            got, asked = [], []
            answer = functools.partial(get, asked, codes)
            with self.subTest(size=size, codes=codes), mock.patch.object(anyvm, "urlopen", answer):
                self.assertFalse(anyvm.download_ranges("http://host/a", size, got.append))
                self.assertEqual((len(got), sorted(asked)), (pieces, sorted(set(asked))))

    def test_file_that_has_changed(self):
        # Its size was asked for before. A part of it can be a complete image.
        url = self.serve_release({"a": bytes(1500)})
        for size in (1000, 2000):
            got = []
            with self.subTest(size=size):
                self.asked.clear()
                self.assertFalse(anyvm.download_ranges(url + "a", size, got.append))
                self.assertEqual(got, [])
                self.assertEqual(len([a for a in self.asked if a[1:3] == (True, 0)]), 1)  # one attempt

    def test_changed_size_with_a_space_behind_it(self):
        def get(req, timeout):
            answer = io.BytesIO(bytes(1000))
            answer.getcode = lambda: 206
            answer.geturl = lambda: req.full_url
            answer.headers = {"Content-Range": "bytes 0-999/1500 "}
            return answer

        with mock.patch.object(anyvm, "urlopen", get):
            self.assertFalse(anyvm.download_ranges("http://host/a", 1000, [].append))

    def test_image_of_unknown_size(self):
        for size in (0, -1):
            with self.subTest(size=size), mock.patch.object(anyvm, "get_remote_file_info", return_value=(size, True)), \
                    mock.patch.object(anyvm, "download_ranges") as download:
                self.assertFalse(anyvm.stream_image("http://host/a.zst", len))
                self.assertEqual(download.call_count, 0)

    def test_image_without_an_end(self):
        url = self.serve_release(self.split(bytes(1100), 100))
        with mock.patch.object(anyvm, "IMAGE_PART_BYTES", 100):
            self.assertFalse(anyvm.stream_image(url + "a.zst", len))


class SshSetupTest(TempDirCase):
    def ssh_g(self, config, host):
        """The options ssh itself takes from this config text for `host`."""
        ssh = shutil.which("ssh")
        if not ssh or os.name == "nt":
            self.skipTest("needs a POSIX ssh")
        # ssh refuses a config others can write to, and a drvfs mount shows
        # every file as 0777: hand it over on stdin.
        p = subprocess.run([ssh, "-G", "-F", "/dev/stdin", host], input=config,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout)
        return dict(line.split(" ", 1) for line in p.stdout.splitlines() if " " in line)

    def test_key_path_is_quoted(self):
        with mock.patch.object(anyvm, "IS_WINDOWS", False):
            self.assertEqual(anyvm.ssh_config_path("/a b/100%/k"), '"/a b/100%%/k"')
        with mock.patch.object(anyvm, "IS_WINDOWS", True):
            self.assertEqual(anyvm.ssh_config_path("C:\\a b\\k"), '"C:/a b/k"')

    def test_ssh_accepts_a_key_path_with_a_space(self):
        options = self.ssh_g("Host *\n  IdentityFile {}\n  Port 7\n".format(
            anyvm.ssh_config_path("/data dir/k")), "somehost")
        self.assertEqual((options["identityfile"], options["port"]), ("/data dir/k", "7"))

    def test_include_that_covers_every_host_is_recognised(self):
        include = "Include config.d/*.conf\n"
        for text, expected in (
                ("", False),
                (include, True),
                ("Port 22\n" + include, True),
                ("  include ~/.ssh/config.d/*\nHost a\n  Port 1\n", True),
                ('Include "config.d/*.conf"\n', True),
                ("Host a\n  Port 1\n\nHost *\n  " + include, True),
                ("Match all\n" + include, True),
                ("Host a\n  Port 1\n\n" + include, False),
                ("Host a\n  Port 1\n  " + include, True),  # the user's own choice
                ("Include {}/*.conf\n".format(os.path.join(os.path.expanduser("~"), ".ssh", "config.d")),
                 " " not in os.path.expanduser("~")),
                ("Include /etc/ssh/ssh_config.d/*.conf\n", False),
                ("Host * !b\n" + include, False),
                ("Match user x\n" + include, False),
                ("# " + include, False),
                # The user reads single files: the whole directory could be too much.
                ("Host work\n  Include config.d/work.conf\n", True),
                ("Host work\n  Include ./config.d/work.conf\n", True),
                ("Include other.conf # config.d/work.conf\n", False),
                ("Host work # *\n" + include, False),
                ("Host work\nInclude config.d/*.conf # only for work\n", True),
                ("Host work\nInclude config.d/*.conf\t\n", True),
                ("Host work\nInclude config.d/work.conf\n", True),
                ("Include config.d/work.conf\n", True)):
            with self.subTest(text=text):
                self.assertIs(anyvm.includes_vm_configs(text), expected)

    def test_guest_config_keeps_what_the_user_wrote(self):
        block = ("StrictHostKeyChecking=no\n\nHost host\n  HostName  192.168.122.2\n"
                 "  Port 2222\n  User me\n  ServerAliveInterval 10\n")
        old = "\n" + block.replace("2222", "22")
        mine = "Compression yes\n\nHost git\n  Port 7\n"
        first = anyvm.merge_guest_ssh_config(mine, block)
        self.assertTrue(first.endswith(mine))
        self.assertEqual(anyvm.merge_guest_ssh_config(first, block), first)
        self.assertEqual(anyvm.merge_guest_ssh_config(old + mine, block), first)
        newer = anyvm.merge_guest_ssh_config(first, block.replace("2222", "3333"))
        self.assertNotIn("2222", newer)
        self.assertTrue(newer.endswith(mine))
        for host, option, value in (("host", "port", "2222"), ("host", "compression", "yes"),
                                    ("git", "port", "7"), ("git", "compression", "yes"),
                                    ("git", "stricthostkeychecking", "false")):
            with self.subTest(host=host, option=option):
                self.assertEqual(self.ssh_g(first, host)[option], value)

    def guest(self, **failing):
        """ssh command of a guest whose .ssh/config is the file "guest".
        failing: exit codes for cat, test, link (test -h), write, mv and
        install (over a symlink), one per call. mute: cat prints nothing."""
        script = self.write("guest.py", b"""
import json, os, sys
name, state, command = sys.argv[1:]
word = command.split()[0]
greeting = b"Welcome\\nanyvm-config\\n"
if word == "echo":
    greeting += command[5:].split(";")[0].encode("ascii") + b"\\n"
    word = "cat"
if ">" in command:
    word = "write" if "cat - >" in command else "install"
elif "-h" in command:
    word = "link"
codes = json.load(open(state))
rc = codes[word].pop(0) if codes.get(word) else 0
json.dump(codes, open(state, "w"))
out = sys.stdout.buffer
if word == "write":
    data = sys.stdin.buffer.read()
    target = name + command.split(".ssh/config")[1]
    open(target, "wb").write(data[:8] if rc else data)
elif word == "test":
    rc = rc or int(not os.path.exists(name))
elif word == "link":
    rc = rc or int(not os.path.islink(name))
elif word == "install" and not rc:
    assert command == "cat .ssh/config.anyvm > .ssh/config && rm -f .ssh/config.anyvm"
    assert os.path.islink(name)
    open(name, "wb").write(open(name + ".anyvm", "rb").read())
elif word == "mv" and not rc:
    os.replace(name + ".anyvm", name)
elif word == "cat" and "mute" not in codes:
    out.write(greeting)
    if not os.path.exists(name):
        sys.exit(1)
    if not rc:
        out.write(open(name, "rb").read())
sys.exit(rc)
""")
        state = self.write("state.json", json.dumps(failing).encode("ascii"))
        return [sys.executable, script, self.path("guest"), state]

    def test_guest_config_is_written_over_ssh(self):
        mine = b"Host caf\xe9\n  Port 7\n"
        self.write("guest", mine)
        anyvm.write_guest_ssh_config(self.guest(cat=[255, 255]), "Host host\n")
        self.assertEqual(self.read("guest"), b"# BEGIN anyvm\nHost host\n\nHost *\n"
                                             b"# END anyvm\n" + mine)
        self.log.assert_not_called()

    def test_guest_without_a_config_gets_one(self):
        anyvm.write_guest_ssh_config(self.guest(), "Host host\n")
        self.assertIn(b"Host host\n", self.read("guest"))

    def test_guest_config_that_is_a_symlink_stays_one(self):
        self.write("dotfile", b"mine")
        try:
            os.symlink(self.path("dotfile"), self.path("guest"))
        except OSError:
            self.skipTest("no symlinks here")
        anyvm.write_guest_ssh_config(self.guest(), "Host host\n")
        self.assertTrue(os.path.islink(self.path("guest")))
        self.assertTrue(self.read("dotfile").endswith(b"mine"))

    def test_guest_config_survives_failures(self):
        for failing in (dict(cat=[255] * 3, test=[255] * 3), dict(cat=[1] * 3), dict(mute=[]),
                        dict(write=[1]), dict(write=[255]), dict(link=[255]), dict(mv=[255])):
            with self.subTest(failing=failing):
                self.write("guest", b"mine")
                self.log.reset_mock()
                anyvm.write_guest_ssh_config(self.guest(**failing), "Host host\n")
                self.assertEqual(self.read("guest"), b"mine")
                self.assertIn("could not update", self.log.call_args[0][0])

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_only_foreign_write_permission_is_dropped(self):
        for before, after in ((0o700, 0o700), (0o750, 0o750), (0o755, 0o755),
                              (0o777, 0o755), (0o770, 0o750), (0o775, 0o755)):
            changed = []
            with self.subTest(before=oct(before)), \
                    mock.patch.object(anyvm.os, "stat",
                                      return_value=mock.Mock(st_mode=0o040000 | before)), \
                    mock.patch.object(anyvm.os, "chmod",
                                      side_effect=lambda path, mode: changed.append(mode)):
                anyvm.drop_foreign_write("/home/me")
                self.assertEqual(changed, [after] if after != before else [])

    def test_permissions_that_cannot_be_changed_are_a_warning(self):
        for name in ("stat", "chmod"):
            with self.subTest(name=name), \
                    mock.patch.object(anyvm, "IS_WINDOWS", False), \
                    mock.patch.object(anyvm.os, "stat", return_value=mock.Mock(st_mode=0o040777)), \
                    mock.patch.object(anyvm.os, "chmod"), \
                    mock.patch.object(anyvm.os, name, side_effect=PermissionError("denied")):
                self.log.reset_mock()
                anyvm.drop_foreign_write("/home/me")
                self.assertIn("denied", str(self.log.call_args))


class Push9pTest(TempDirCase):
    def setUp(self):
        super().setUp()
        for name in ("sub", "skip"):
            os.makedirs(self.path("share", name))
            self.write(os.path.join("share", name, "b"), b"b")
        self.write(os.path.join("share", "a"), b"a")
        os.mkdir(self.path("guest"))

    def push(self):
        with mock.patch.object(anyvm, "IS_WINDOWS", False), \
                mock.patch.object(anyvm.sys, "platform", "linux"), \
                mock.patch.object(anyvm.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(anyvm.os, "getuid", return_value=0, create=True), \
                mock.patch.object(anyvm.os, "getgid", return_value=0, create=True), \
                mock.patch.object(anyvm.tempfile, "mkdtemp", return_value=self.path("guest")), \
                mock.patch.object(anyvm.subprocess, "call", return_value=0):
            anyvm.sync_9p("564", self.path("share"), "/work", excludes=["skip"])

    def test_everything_but_the_excludes_is_sent(self):
        self.push()
        self.assertEqual(self.read(os.path.join("guest", "work", "a")), b"a")
        self.assertEqual(self.read(os.path.join("guest", "work", "sub", "b")), b"b")
        self.assertFalse(os.path.exists(self.path("guest", "work", "skip")))
        self.assertEqual(self.log.call_args[0][0], "9p sync complete.")

    def test_failed_copy_stops_the_run(self):
        for name in ("a", "b"):  # at the top, and in a subdirectory
            def full(src, dst, *args):
                if os.path.basename(src.name) == name:
                    raise OSError("no space left")

            with self.subTest(name=name), \
                    mock.patch.object(anyvm.shutil, "copyfileobj", side_effect=full), \
                    mock.patch.object(sys, "stderr", io.StringIO()) as stderr:
                with self.assertRaises(SystemExit) as stop:
                    self.push()
                self.assertEqual(stop.exception.code, 1)
                self.assertIn("9p sync failed", stderr.getvalue())
                self.assertNotIn(mock.call("9p sync complete."), self.log.call_args_list)

    def test_unreadable_directory_stops_the_run(self):
        real = os.listdir

        def listdir(path="."):
            if os.path.basename(path) == "deeper":
                raise PermissionError("cannot list")
            return real(path)

        for tree in (("share", "sub"), ("guest", "work", "sub")):
            os.makedirs(self.path(*tree + ("deeper",)))
        with mock.patch.object(anyvm.os, "listdir", side_effect=listdir), \
                mock.patch.object(sys, "stderr", io.StringIO()), \
                self.assertRaises(SystemExit):
            self.push()

    def test_single_file_and_what_has_no_content(self):
        share = self.path("share")
        self.addCleanup(setattr, self, "path", self.path)
        plain = self.path
        self.path = lambda *n: plain("share", "a") if n == ("share",) else plain(*n)
        self.push()
        self.assertEqual(self.read(os.path.join("guest", "work", "a")), b"a")
        self.path = plain
        with mock.patch.object(anyvm.stat, "S_ISREG", return_value=False):  # a pipe
            self.assertEqual(anyvm._copy_to_9p(os.path.join(share, "a"), plain("guest", "pipe")), 0)
        self.assertFalse(os.path.exists(plain("guest", "pipe")))
        self.assertIn("not a file or directory", self.log.call_args[0][0])

    def test_link_that_leads_nowhere_is_skipped(self):
        for code in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            with self.subTest(code=code), \
                    mock.patch.object(anyvm.os, "stat", side_effect=OSError(code, "no target")):
                self.assertEqual(anyvm._copy_to_9p("link", self.path("guest", "link")), 0)
        with mock.patch.object(anyvm.os, "stat", side_effect=OSError(errno.EACCES, "denied")):
            self.assertEqual(anyvm._copy_to_9p("file", self.path("guest", "file")), 1)

    def test_link_to_a_directory_above_is_not_followed(self):
        try:
            os.symlink(self.path("share"), self.path("share", "sub", "up"), True)
        except OSError:
            self.skipTest("no symlinks here")
        self.push()
        self.assertEqual(os.listdir(self.path("guest", "work", "sub")), ["b"])

    def test_attributes_the_guest_refuses_do_not_stop_the_run(self):
        with mock.patch.object(anyvm.shutil, "copystat", side_effect=OSError("wstat refused")):
            self.push()
        self.assertEqual(self.read(os.path.join("guest", "work", "sub", "b")), b"b")
        self.assertEqual(self.log.call_args[0][0], "9p sync complete.")

    def test_guest_directory_that_cannot_be_made_stops_the_run(self):
        self.write(os.path.join("guest", "work"), b"a file, not a directory")
        with mock.patch.object(sys, "stderr", io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                self.push()
        self.assertIn("cannot create /work", stderr.getvalue())

    @unittest.skipIf(os.name == "nt", "the push needs a Linux host")
    def test_read_only_file_of_an_earlier_push_is_replaced(self):
        for name in ("a", os.path.join("sub", "b")):
            os.chmod(self.path("share", name), 0o444)
        self.push()
        for name in ("a", os.path.join("sub", "b")):
            path = self.path("share", name)
            os.chmod(path, 0o644)
            self.write(os.path.join("share", name), b"newer")
            self.addCleanup(os.chmod, self.path("guest", "work", name), 0o644)
        self.push()
        self.assertEqual(self.read(os.path.join("guest", "work", "a")), b"newer")
        self.assertEqual(self.read(os.path.join("guest", "work", "sub", "b")), b"newer")

    def test_dangling_symlinks_are_skipped(self):
        try:
            for name in ("dead", os.path.join("sub", "dead")):
                os.symlink("nowhere", self.path("share", name))
        except OSError:
            self.skipTest("no symlinks here")
        self.push()
        self.assertEqual(sorted(os.listdir(self.path("guest", "work"))), ["a", "sub"])
        self.assertEqual(os.listdir(self.path("guest", "work", "sub")), ["b"])


class HelpOptionTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, ANYVM] + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)

    def test_help_of_the_guest_command_is_not_ours(self):
        with tempfile.TemporaryDirectory() as empty:
            for flag in ("-h", "--help"):
                with self.subTest(flag=flag):
                    p = self.run_cli("--os", "freebsd", "--release", "15.0", "--dry-run",
                                     "--data-dir", empty, "--", "df", flag)
                    self.assertNotIn("Usage:", p.stdout)
                    self.assertIn("--dry-run needs a local qcow2 image", p.stdout)

    def test_own_help(self):
        for args in ((), ("-h",), ("--os", "freebsd", "--help"), ("--help", "--", "df")):
            with self.subTest(args=args):
                p = self.run_cli(*args)
                self.assertEqual(p.returncode, 0)
                self.assertIn("Usage:", p.stdout)


if __name__ == "__main__":
    unittest.main()
