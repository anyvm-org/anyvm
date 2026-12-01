import importlib.util
import json
import os
import shutil
import sys
import tempfile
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

REPO = "anyvm-org/freebsd-builder"
TAG = "v2.2.9"


def entry(tag, release, arch="x86_64", desktop=False, build=True):
    return {"tag": tag, "release": release, "arch": arch, "sync": "rsync",
            "shutdown": "poweroff", "desktop": desktop, "build": build}


# Shaped like freebsd-builder v2.2.9's releases.json: a base release per
# arch, -zfs and desktop variants, and an older release switched off.
FREEBSD_INDEX = {
    "os": "freebsd",
    "releases": [
        entry("14.5", "14.5"),
        entry("14.5-aarch64", "14.5", "aarch64"),
        entry("15.1", "15.1"),
        entry("15.1-aarch64", "15.1", "aarch64"),
        entry("15.1-xfce", "15.1-xfce", desktop=True),
        entry("15.1-zfs", "15.1-zfs"),
        entry("15.1-zfs-riscv64", "15.1-zfs", "riscv64"),
        entry("16.0", "16.0", build=False),
    ],
}


def names(releases):
    return [a["browser_download_url"].split("/")[-1]
            for r in releases for a in r["assets"]]


class ReleaseIndexToReleasesTests(unittest.TestCase):
    def test_built_entries_become_image_assets_of_one_release(self):
        rel = AV.release_index_to_releases(FREEBSD_INDEX, "freebsd", REPO, TAG)
        self.assertEqual(len(rel), 1)
        self.assertEqual(rel[0]["tag_name"], TAG)
        self.assertEqual(rel[0]["published_at"], "")
        self.assertEqual(rel[0]["assets"][0]["browser_download_url"],
                         "https://github.com/anyvm-org/freebsd-builder/releases/"
                         "download/v2.2.9/freebsd-14.5.qcow2.zst")
        self.assertNotIn("freebsd-16.0.qcow2.zst", names(rel))
        self.assertIn("freebsd-15.1-zfs-riscv64.qcow2.zst", names(rel))

    def test_rejects_an_index_for_another_os(self):
        self.assertIsNone(AV.release_index_to_releases(FREEBSD_INDEX, "netbsd", REPO, TAG))

    def test_rejects_malformed_documents(self):
        for doc in (None, [], {"os": "freebsd"}, {"os": "freebsd", "releases": {}},
                    {"os": "freebsd", "releases": ["15.1"]},
                    {"os": "freebsd", "releases": [{"release": "15.1", "build": True}]},
                    {"os": "freebsd", "releases": [{"tag": "", "build": True}]}):
            self.assertIsNone(AV.release_index_to_releases(doc, "freebsd", REPO, TAG), doc)

    def test_rejects_tags_that_could_leave_the_data_dir(self):
        for bad in ("../15.1", "15.1/../../x", "a/b", "a\\b", ".hidden", "-15.1",
                    "15.1 ", "15.1\n"):
            doc = {"os": "freebsd", "releases": [entry("15.1", "15.1"), entry(bad, "15.1")]}
            self.assertIsNone(AV.release_index_to_releases(doc, "freebsd", REPO, TAG), repr(bad))

    def test_accepts_every_real_tag_shape(self):
        for good in ("15.1", "15.1-zfs-aarch64", "24.03-LTS-SP4-loongarch64",
                     "nt10.0-043-2555", "0m41.1", "r151060", "continuous-desktop", "2025-i386"):
            doc = {"os": "freebsd", "releases": [entry(good, good)]}
            self.assertEqual(len(names(AV.release_index_to_releases(doc, "freebsd", REPO, TAG))), 1, good)

    def test_non_boolean_build_rejects_the_document(self):
        for value in ("true", 1, None):
            doc = {"os": "freebsd", "releases": [entry("15.1", "15.1"),
                                                 entry("15.1-aarch64", "15.1", "aarch64", build=value)]}
            self.assertIsNone(AV.release_index_to_releases(doc, "freebsd", REPO, TAG), repr(value))
        missing = {"os": "freebsd", "releases": [{"tag": "15.1"}]}
        self.assertIsNone(AV.release_index_to_releases(missing, "freebsd", REPO, TAG))

    def test_overlong_tag_is_rejected(self):
        doc = {"os": "freebsd", "releases": [entry("15.1", "15.1"), entry("9" * 5000, "9")]}
        self.assertIsNone(AV.release_index_to_releases(doc, "freebsd", REPO, TAG))
        doc = {"os": "freebsd", "releases": [entry("1" + "0" * 127, "1")]}
        self.assertEqual(len(names(AV.release_index_to_releases(doc, "freebsd", REPO, TAG))), 1)


class FindLatestReleaseFromIndexTests(unittest.TestCase):
    def latest(self, index, os_name, arch):
        rel = AV.release_index_to_releases(index, os_name, "anyvm-org/x", TAG)
        return AV.find_latest_release(rel, arch, os_name)[0]

    def test_second_token_rule_picks_the_base_release(self):
        self.assertEqual(self.latest(FREEBSD_INDEX, "freebsd", ""), "15.1")
        self.assertEqual(self.latest(FREEBSD_INDEX, "freebsd", "x86_64"), "15.1")
        self.assertEqual(self.latest(FREEBSD_INDEX, "freebsd", "aarch64"), "15.1")
        self.assertEqual(self.latest(FREEBSD_INDEX, "freebsd", "riscv64"), "15.1")

    def test_switched_off_release_is_not_picked(self):
        self.assertNotEqual(self.latest(FREEBSD_INDEX, "freebsd", ""), "16.0")

    def test_newest_version_wins_whatever_the_entry_order(self):
        # An index has no published_at; the pick must still be the highest
        # version, not the last entry listed.
        index = {"os": "freebsd", "releases": [
            entry("15.1", "15.1"), entry("13.5", "13.5"), entry("14.5", "14.5")]}
        self.assertEqual(self.latest(index, "freebsd", ""), "15.1")
        index["releases"].reverse()
        self.assertEqual(self.latest(index, "freebsd", ""), "15.1")

    def test_no_image_for_the_arch_gives_empty(self):
        self.assertEqual(self.latest(FREEBSD_INDEX, "freebsd", "s390x"), "")

    def test_hyphenated_release_names_keep_the_full_name(self):
        index = {"os": "openeuler", "releases": [
            entry("24.03-LTS-SP4", "24.03-LTS-SP4"),
            entry("24.03-LTS-SP4-loongarch64", "24.03-LTS-SP4", "loongarch64"),
            entry("26.09", "26.09"),
            entry("26.09-aarch64", "26.09", "aarch64"),
        ]}
        self.assertEqual(self.latest(index, "openeuler", ""), "26.09")
        self.assertEqual(self.latest(index, "openeuler", "loongarch64"), "24.03-LTS-SP4")
        libernt = {"os": "libernt", "releases": [
            entry("nt10.0-043-2555", "nt10.0-043-2555"),
            entry("nt10.0-043-2555-aarch64", "nt10.0-043-2555", "aarch64"),
        ]}
        self.assertEqual(self.latest(libernt, "libernt", "aarch64"), "nt10.0-043-2555")

    def test_openeuler_x86_ignores_a_newer_arm_only_image(self):
        index = {"os": "openeuler", "releases": [
            entry("24.03-LTS-SP4", "24.03-LTS-SP4"),
            entry("26.09-aarch64", "26.09", "aarch64"),
        ]}
        self.assertEqual(self.latest(index, "openeuler", ""), "24.03-LTS-SP4")
        self.assertEqual(self.latest(index, "openeuler", "aarch64"), "26.09")


class FindLatestReleaseFromApiListTests(unittest.TestCase):
    """The API listing (several releases, newest first, each with
    published_at) goes through the same function."""

    @staticmethod
    def release(published, *images):
        return {"published_at": published, "assets": [
            {"browser_download_url": "https://github.com/anyvm-org/freebsd-builder/"
             "releases/download/v/" + name} for name in images]}

    def test_an_older_release_cannot_override_the_newest_one(self):
        data = [self.release("2026-11-01T00:00:00Z", "freebsd-14.5.qcow2.zst",
                             "freebsd-15.1.qcow2.zst"),
                self.release("2026-10-01T00:00:00Z", "freebsd-16.0.qcow2.zst")]
        self.assertEqual(AV.find_latest_release(data, "", "freebsd"),
                         ("15.1", "2026-11-01T00:00:00Z"))

    def test_an_xz_only_version_can_win(self):
        published = "2026-11-01T00:00:00Z"
        data = [self.release(published, "freebsd-15.1.qcow2.xz", "freebsd-14.5.qcow2.zst")]
        self.assertEqual(AV.find_latest_release(data, "", "freebsd"), ("15.1", published))

    def test_highest_version_within_a_release_wins(self):
        data = [self.release("2026-11-01T00:00:00Z", "freebsd-15.1.qcow2.xz",
                             "freebsd-14.5.qcow2.zst", "freebsd-15.1-aarch64.qcow2.zst")]
        self.assertEqual(AV.find_latest_release(data, "", "freebsd")[0], "15.1")
        self.assertEqual(AV.find_latest_release(data, "aarch64", "freebsd")[0], "15.1")

    def test_no_image_asset_gives_empty(self):
        data = [self.release("2026-11-01T00:00:00Z", "freebsd-15.1-id_rsa.pub",
                             "freebsd.qcow2.zst")]
        self.assertEqual(AV.find_latest_release(data, "", "freebsd"), ("", ""))


class LoadReleaseIndexTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="anyvm-relidx-")
        self.cache = os.path.join(self.dir, TAG, "releases.json")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def load(self, fetch_result):
        with mock.patch.object(AV, "fetch_release_index_text",
                               return_value=fetch_result) as fetch:
            rel = AV.load_release_index(REPO, TAG, "freebsd", self.dir)
        return rel, fetch

    def test_rate_limit_statuses_are_not_cached(self):
        for status in (403, 429):
            rel, fetch = self.load((None, status))
            self.assertIsNone(rel)
            fetch.assert_called_once()
            self.assertFalse(os.path.exists(self.cache))

    def test_corrupt_utf8_cache_is_replaced(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "wb") as f:
            f.write(b"\xff")
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))
        with open(self.cache, encoding="utf-8") as f:
            self.assertEqual(json.load(f), FREEBSD_INDEX)

    def test_oversized_cache_is_not_read(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "w") as f:
            f.write(json.dumps(FREEBSD_INDEX) + " " * AV.RELEASE_INDEX_MAX_BYTES)
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIsNotNone(rel)

    def test_failed_cleanup_after_a_failed_replace_is_not_fatal(self):
        removed = []

        def blocked_remove(path):
            removed.append(path)
            raise PermissionError("cleanup blocked")

        with mock.patch.object(AV.os, "replace", side_effect=OSError("replace blocked")), \
                mock.patch.object(AV.os, "remove", side_effect=blocked_remove):
            rel, _ = self.load((json.dumps(FREEBSD_INDEX), 200))
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))
        self.assertEqual(len(removed), 1)
        self.assertEqual(os.path.dirname(removed[0]), os.path.dirname(self.cache))
        self.assertTrue(os.path.basename(removed[0]).startswith("releases.json."))
        self.assertTrue(removed[0].endswith(".tmp"))

    def test_fetches_from_the_pinned_release_and_caches(self):
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertEqual(fetch.call_args[0][0],
                         "https://github.com/anyvm-org/freebsd-builder/releases/"
                         "download/v2.2.9/releases.json")
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))
        with open(self.cache) as f:
            self.assertEqual(json.load(f), FREEBSD_INDEX)
        self.assertEqual(os.listdir(os.path.dirname(self.cache)), ["releases.json"])

    def test_cache_is_written_as_utf8(self):
        doc = dict(FREEBSD_INDEX, note=u"snow \u2603")
        rel, _ = self.load((json.dumps(doc, ensure_ascii=False), 200))
        self.assertIsNotNone(rel)
        with open(self.cache, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["note"], u"snow \u2603")
        os.remove(self.cache)
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)
        rel, fetch = self.load((None, 0))
        fetch.assert_not_called()
        self.assertIsNotNone(rel)

    def test_deeply_nested_body_falls_back(self):
        rel, _ = self.load(("[" * 100000 + "]" * 100000, 200))
        self.assertIsNone(rel)
        self.assertFalse(os.path.exists(self.cache))
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "w") as f:
            f.write("[" * 100000 + "]" * 100000)
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIsNotNone(rel)

    def test_cached_index_needs_no_network(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "w") as f:
            json.dump(FREEBSD_INDEX, f)
        rel, fetch = self.load((None, 0))
        fetch.assert_not_called()
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))

    def test_unreadable_cache_is_fetched_again(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "w") as f:
            f.write("{truncated")
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))
        with open(self.cache) as f:
            self.assertEqual(json.load(f), FREEBSD_INDEX)

    def test_cached_index_for_another_os_is_fetched_again(self):
        os.makedirs(os.path.dirname(self.cache))
        with open(self.cache, "w") as f:
            json.dump({"os": "netbsd", "releases": []}, f)
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))

    def test_cache_path_that_cannot_be_read_or_replaced(self):
        # A directory where the cache file should be: open() fails, the
        # index is fetched, and the failed replace is not fatal.
        os.makedirs(self.cache)
        rel, fetch = self.load((json.dumps(FREEBSD_INDEX), 200))
        fetch.assert_called_once()
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))
        self.assertTrue(os.path.isdir(self.cache))
        # The failed replace leaves no temporary file behind.
        self.assertEqual(os.listdir(os.path.dirname(self.cache)), ["releases.json"])

    def test_missing_asset_falls_back(self):
        rel, _ = self.load((None, 404))
        self.assertIsNone(rel)
        self.assertFalse(os.path.exists(self.cache))

    def test_network_failure_falls_back(self):
        rel, _ = self.load((None, 0))
        self.assertIsNone(rel)

    def test_non_index_document_falls_back_and_is_not_cached(self):
        for body in ("<html>not json</html>", json.dumps({"os": "netbsd", "releases": []})):
            rel, _ = self.load((body, 200))
            self.assertIsNone(rel, body)
            self.assertFalse(os.path.exists(self.cache), body)

    def test_cache_write_failure_still_returns_the_index(self):
        with open(os.path.join(self.dir, TAG), "w") as f:
            f.write("a file where the tag directory should be")
        rel, _ = self.load((json.dumps(FREEBSD_INDEX), 200))
        self.assertIn("freebsd-15.1.qcow2.zst", names(rel))


class FakeResponse(object):
    def __init__(self, body):
        self.body = body
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.body if size < 0 else self.body[:size]

    def close(self):
        pass


class FetchReleaseIndexTextTests(unittest.TestCase):
    URL = "https://github.com/anyvm-org/freebsd-builder/releases/download/v2.2.9/releases.json"

    def fetch(self, *outcomes):
        """Each outcome: bytes (a 200 body) or an exception to raise."""
        calls = []

        def fake_urlopen(req, timeout=None):
            calls.append((req.full_url, timeout))
            outcome = outcomes[len(calls) - 1]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        with mock.patch.object(AV, "urlopen", fake_urlopen), \
                mock.patch.object(AV.time, "sleep") as sleep:
            result = AV.fetch_release_index_text(self.URL)
        return result, calls, sleep

    def http_error(self, code):
        return AV.HTTPError(self.URL, code, "fixture", {}, None)

    def test_success_is_bounded_and_timed(self):
        resp = FakeResponse(b'{"os": "freebsd"}')
        result, calls, _ = self.fetch(resp)
        self.assertEqual(result, ('{"os": "freebsd"}', 200))
        self.assertEqual(calls, [(self.URL, 20)])
        self.assertEqual(resp.read_sizes, [AV.RELEASE_INDEX_MAX_BYTES + 1])

    def test_missing_asset_is_not_retried(self):
        result, calls, sleep = self.fetch(self.http_error(404))
        self.assertEqual(result, (None, 404))
        self.assertEqual(len(calls), 1)
        sleep.assert_not_called()

    def test_refusal_is_not_retried(self):
        result, calls, _ = self.fetch(self.http_error(403))
        self.assertEqual(result, (None, 403))
        self.assertEqual(len(calls), 1)

    def test_server_errors_and_timeouts_are_retried_within_the_budget(self):
        result, calls, sleep = self.fetch(self.http_error(503), TimeoutError("stalled"),
                                          FakeResponse(b"{}"))
        self.assertEqual(result, ("{}", 200))
        self.assertEqual(len(calls), 3)
        self.assertEqual([c[0][0] for c in sleep.call_args_list], [1, 2])
        result, calls, _ = self.fetch(self.http_error(429), TimeoutError("stalled"),
                                      TimeoutError("stalled"))
        self.assertEqual(result, (None, 0))
        self.assertEqual(len(calls), 3)

    def test_empty_oversized_or_non_utf8_bodies_are_refused(self):
        for body in (b"", b" " * (AV.RELEASE_INDEX_MAX_BYTES + 1), b"\xff\xfe"):
            result, calls, _ = self.fetch(FakeResponse(body))
            self.assertEqual(result, (None, 0))
            self.assertEqual(len(calls), 1)


class PathExistsExactTests(unittest.TestCase):
    def test_case_must_match_the_directory_entry(self):
        path = os.path.join("cache", "openeuler-24.03-lts-sp4.qcow2")
        with mock.patch.object(AV.os.path, "exists", return_value=True), \
                mock.patch.object(AV.os, "listdir", return_value=["openeuler-24.03-LTS-SP4.qcow2"]):
            self.assertFalse(AV.path_exists_exact(path))
        with mock.patch.object(AV.os.path, "exists", return_value=True), \
                mock.patch.object(AV.os, "listdir", return_value=["openeuler-24.03-lts-sp4.qcow2"]):
            self.assertTrue(AV.path_exists_exact(path))
        with mock.patch.object(AV.os.path, "exists", return_value=True), \
                mock.patch.object(AV.os, "listdir", side_effect=OSError("gone")):
            self.assertFalse(AV.path_exists_exact(path))
        with mock.patch.object(AV.os.path, "exists", return_value=False):
            self.assertFalse(AV.path_exists_exact(path))


class Selected(Exception):
    pass


class MainRoutingTests(unittest.TestCase):
    """The real main() up to image selection (its "Using link: ..." debug
    line), with the network faked: fetch_url_content_ex answers from
    self.web, check_url_exists from self.probes, both recorded."""

    BASE = "https://github.com/anyvm-org/freebsd-builder/releases/download/"
    API = "https://api.github.com/repos/anyvm-org/freebsd-builder/releases"

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="anyvm-main-")
        self.tag = "v" + AV.DEFAULT_BUILDER_VERSIONS["freebsd"]
        self.web = {}
        self.probes = {}
        self.fetched = []
        self.probed = []
        self.logged = []

    def tearDown(self):
        shutil.rmtree(self.dir)

    def image(self, name, tag=None):
        return self.BASE + (tag or self.tag) + "/" + name

    def serve_index(self, doc, tag=None):
        self.web[self.BASE + (tag or self.tag) + "/releases.json"] = (json.dumps(doc), 200)

    def serve_api(self, *releases):
        self.web[self.API] = (json.dumps(list(releases)), 200)

    def api_release(self, tag, published, *names):
        return {"tag_name": tag, "published_at": published,
                "assets": [{"browser_download_url": self.image(n, tag)} for n in names]}

    def write(self, path, text=""):
        if not os.path.isdir(os.path.dirname(path)):
            os.makedirs(os.path.dirname(path))
        with open(path, "w") as f:
            f.write(text)

    def api_cache(self, *releases):
        self.write(os.path.join(self.dir, "freebsd", "anyvm-org_freebsd-builder-releases.json"),
                   json.dumps(list(releases)))

    def fake_fetch(self, url, debug=False, headers=None):
        self.fetched.append(url)
        return self.web.get(url, (None, 404))

    def fake_probe(self, url, debug=False):
        self.probed.append(url)
        return self.probes.get(url, False)

    def fake_debuglog(self, enabled, msg):
        if msg.startswith("Using link: "):
            raise Selected(msg[len("Using link: "):])

    def run_main(self, *args, **kw):
        """Returns the selected link, or with expect=SystemExit the exit."""
        argv = ["anyvm.py"] + list(args) + ["--data-dir", self.dir]
        real_which = shutil.which

        def which(name, *a, **k):
            # main() refuses to start without ssh and zstd; a CI runner
            # need not have them, and nothing here runs them.
            return "/usr/bin/" + name if name in ("ssh", "zstd") else real_which(name, *a, **k)

        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(AV, "fetch_url_content_ex", self.fake_fetch), \
                mock.patch.object(AV, "fetch_release_index_text",
                                  lambda url, debug=False: self.fake_fetch(url)), \
                mock.patch.object(AV, "check_url_exists", self.fake_probe), \
                mock.patch.object(AV, "debuglog", self.fake_debuglog), \
                mock.patch.object(AV, "log", self.logged.append), \
                mock.patch.object(AV, "setup_download_proxy", lambda *a, **k: None), \
                mock.patch.object(AV, "find_qemu", lambda binary: binary), \
                mock.patch.object(AV.shutil, "which", which), \
                mock.patch.object(AV.platform, "machine", return_value=kw.get("machine", "x86_64")):
            with self.assertRaises(kw.get("expect", Selected)) as cm:
                AV.main()
        return str(cm.exception)

    def api_calls(self):
        return [u for u in self.fetched if "api.github.com" in u]

    def test_cold_default_reads_the_index_and_never_the_api(self):
        self.serve_index(FREEBSD_INDEX)
        self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
        self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-15.1.qcow2.zst"))
        self.assertEqual(self.fetched, [self.BASE + self.tag + "/releases.json"])

    def test_xz_image_is_found_without_the_api(self):
        self.serve_index(FREEBSD_INDEX)
        self.probes[self.image("freebsd-15.1.qcow2.xz")] = True
        self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-15.1.qcow2.xz"))
        self.assertEqual(self.api_calls(), [])

    def test_warm_run_needs_no_network(self):
        self.serve_index(FREEBSD_INDEX)
        self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
        self.run_main("--os", "freebsd")
        self.write(os.path.join(self.dir, "freebsd", self.tag, "freebsd-15.1.qcow2"))
        del self.fetched[:], self.probed[:]
        self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-15.1.qcow2.zst"))
        self.assertEqual((self.fetched, self.probed), ([], []))

    def test_image_only_in_the_cache_dir_needs_no_network(self):
        cache = os.path.join(self.dir, "cache")
        self.write(os.path.join(self.dir, "freebsd", self.tag, "releases.json"), json.dumps(FREEBSD_INDEX))
        self.write(os.path.join(cache, "freebsd", self.tag, "freebsd-15.1.qcow2"))
        self.assertEqual(self.run_main("--os", "freebsd", "--cache-dir", cache, "--snapshot"),
                         self.image("freebsd-15.1.qcow2.zst"))
        self.assertEqual((self.fetched, self.probed), ([], []))

    def test_explicit_release_skips_the_index(self):
        self.probes[self.image("freebsd-14.5.qcow2.zst")] = True
        self.assertEqual(self.run_main("--os", "freebsd", "--release", "14.5"),
                         self.image("freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.fetched, [])

    def test_builder_without_an_index_falls_back_to_the_api(self):
        self.serve_api(self.api_release("v2.0.0", "2026-01-01T00:00:00Z", "freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", "--builder", "2.0.0"),
                         self.image("freebsd-14.5.qcow2.zst", "v2.0.0"))
        self.assertEqual(self.fetched, [self.BASE + "v2.0.0/releases.json", self.API])

    def test_cached_api_listing_with_the_tag_keeps_precedence(self):
        self.serve_index(FREEBSD_INDEX)
        self.api_cache(self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.fetched, [])

    def test_stale_or_damaged_api_listing_does_not_block_the_index(self):
        for listing in ([self.api_release("v1.0.0", "2026-01-01T00:00:00Z", "freebsd-13.5.qcow2.zst")],
                        "{truncated"):
            self.write(os.path.join(self.dir, "freebsd", "anyvm-org_freebsd-builder-releases.json"),
                       listing if isinstance(listing, str) else json.dumps(listing))
            self.serve_index(FREEBSD_INDEX)
            self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
            self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-15.1.qcow2.zst"))
            self.assertEqual(self.api_calls(), [])

    def test_arm_host_falls_back_to_x86_64_when_the_index_has_no_arm_image(self):
        self.serve_index({"os": "freebsd", "releases": [entry("15.1", "15.1")]})
        self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
        self.assertEqual(self.run_main("--os", "freebsd", machine="aarch64"),
                         self.image("freebsd-15.1.qcow2.zst"))
        self.assertEqual(self.logged.count("No aarch64 release found for freebsd. Falling back to x86_64."), 1)
        self.assertEqual(self.api_calls(), [])

    def test_inconclusive_arm_probe_never_switches_to_x86_64(self):
        self.serve_index(FREEBSD_INDEX)
        self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
        self.serve_api(self.api_release(self.tag, "2026-11-01T00:00:00Z",
                                        "freebsd-15.1.qcow2.zst", "freebsd-15.1-aarch64.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", machine="aarch64"),
                         self.image("freebsd-15.1-aarch64.qcow2.zst"))
        self.assertNotIn(self.image("freebsd-15.1.qcow2.zst"), self.probed)

    def test_unresolved_index_pick_keeps_the_builder_pin(self):
        self.serve_index(FREEBSD_INDEX)
        self.serve_api(self.api_release("v9.9.9", "2026-12-01T00:00:00Z", "freebsd-15.1.qcow2.zst"),
                       self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-14.5.qcow2.zst"))

    def test_index_without_the_requested_arch_falls_back_to_the_api(self):
        self.serve_index({"os": "freebsd", "releases": [entry("15.1", "15.1")]})
        self.serve_api(self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-15.1-aarch64.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", "--arch", "aarch64"),
                         self.image("freebsd-15.1-aarch64.qcow2.zst"))

    def test_api_listing_with_the_tag_but_no_image_does_not_block_the_index(self):
        for listing in ([self.api_release(self.tag, "2026-11-01T00:00:00Z")],
                        [self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-15.1-id_rsa.pub")],
                        {"message": "not a listing"}):
            self.write(os.path.join(self.dir, "freebsd", "anyvm-org_freebsd-builder-releases.json"),
                       json.dumps(listing))
            self.serve_index(FREEBSD_INDEX)
            self.probes[self.image("freebsd-15.1.qcow2.zst")] = True
            self.assertEqual(self.run_main("--os", "freebsd"), self.image("freebsd-15.1.qcow2.zst"))
            self.assertEqual(self.api_calls(), [])

    def test_unresolved_index_pick_restores_the_arch(self):
        # The index proposes x86_64 (no arm image listed) on an arm host;
        # the x86_64 probe fails, so the API path must pick for aarch64.
        self.serve_index({"os": "freebsd", "releases": [entry("15.1", "15.1")]}, "v2.0.0")
        self.serve_api(self.api_release("v9.9.9", "2026-12-01T00:00:00Z", "freebsd-16.0-aarch64.qcow2.zst"),
                       self.api_release("v2.0.0", "2026-01-01T00:00:00Z",
                                        "freebsd-14.5-aarch64.qcow2.zst", "freebsd-15.1.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", "--builder", "2.0.0", machine="aarch64"),
                         self.image("freebsd-14.5-aarch64.qcow2.zst", "v2.0.0"))
        self.assertNotIn("No aarch64 release found for freebsd. Falling back to x86_64.", self.logged)

    def test_explicit_release_keeps_the_direct_arch_fallback(self):
        self.probes[self.image("freebsd-15.1.qcow2.xz")] = True
        self.assertEqual(self.run_main("--os", "freebsd", "--release", "15.1", machine="aarch64"),
                         self.image("freebsd-15.1.qcow2.xz"))
        self.assertEqual(self.fetched, [])

    def test_empty_index_falls_back_to_the_api_arch_fallback(self):
        self.serve_index({"os": "freebsd", "releases": []})
        self.serve_api(self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", machine="aarch64"),
                         self.image("freebsd-14.5.qcow2.zst"))
        self.assertEqual(self.fetched, [self.image("releases.json"), self.API])
        self.assertEqual(self.probed, [])
        self.assertEqual(self.logged.count("No aarch64 release found for freebsd. Falling back to x86_64."), 1)

    def test_builder_value_that_is_not_a_tag_skips_the_index(self):
        self.run_main("--os", "freebsd", "--builder", "2.2.9/extra", expect=SystemExit)
        self.assertEqual([u for u in self.fetched if u.endswith("releases.json")], [])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "freebsd", "v2.2.9")))

    def test_cache_dir_hit_needs_the_exact_case(self):
        # Cached as "...-zfs", asked for "...-ZFS": on a case-insensitive
        # filesystem the file "exists", but the shortcut must not be taken,
        # so the published spelling comes from the API listing.
        cache = os.path.join(self.dir, "cache")
        self.write(os.path.join(cache, "freebsd", self.tag, "freebsd-15.1-zfs.qcow2"))
        self.serve_api(self.api_release(self.tag, "2026-11-01T00:00:00Z", "freebsd-15.1-zfs.qcow2.zst"))
        self.assertEqual(self.run_main("--os", "freebsd", "--release", "15.1-ZFS", "--cache-dir", cache),
                         self.image("freebsd-15.1-zfs.qcow2.zst"))
        self.assertIn(self.image("freebsd-15.1-ZFS.qcow2.zst"), self.probed)

    def test_index_pick_still_gets_the_freebsd_seabios_switch(self):
        self.serve_index({"os": "freebsd", "releases": [entry("11.4", "11.4")]})
        self.probes[self.image("freebsd-11.4.qcow2.zst")] = True
        self.run_main("--os", "freebsd")
        self.assertIn("Using release: 11.4", self.logged)
        self.assertTrue([m for m in self.logged if m.startswith("FreeBSD 11.4: booting via SeaBIOS")],
                        self.logged)


if __name__ == "__main__":
    unittest.main()
