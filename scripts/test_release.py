"""Synthetic release recovery tests; no registry or GitHub access."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release

SHA = "a" * 40
OTHER = "b" * 40
D = "sha256:" + "1" * 64
E = "sha256:" + "2" * 64
IMAGE = "ghcr.io/example/project"


class FakeRelease(release.Release):
    def __init__(self):
        self.sha = SHA
        self.version = "0.0.1"
        self.repo = "example/project"
        self.image = IMAGE
        self.tag = "v0.0.1"
        self.candidate = "sha-" + SHA
        self.tags = {self.candidate: D, D: D}
        self.source = None
        self.published = None
        self.is_current = True
        self.events = []

    def current(self):
        return self.is_current

    def source_sha(self):
        return self.source

    def github_release(self):
        return self.published

    def manifest(self, tag):
        return self.tags.get(tag)

    def ensure_tag(self, tag, digest, mutable=False):
        release.require(self.current(), "stale")
        existing = self.tags.get(tag)
        release.require(mutable or existing in (None, digest), "conflict")
        self.tags[tag] = digest
        self.events.append(tag)

    def fake_run(self, *args):
        self.events.append(args[0])
        if args[:3] == ("gh", "release", "create"):
            self.source = SHA
            self.published = {"body": args[-1], "draft": False, "prerelease": False}
            return ""
        raise AssertionError("unexpected command: " + args[0])


class ReleaseTests(unittest.TestCase):
    def test_candidate_selection(self):
        self.assertIsNone(release.choose_candidate(None, None))
        for candidate, version in ((D, None), (None, D), (D, D)):
            self.assertEqual(release.choose_candidate(candidate, version), D)
        with self.assertRaises(RuntimeError):
            release.choose_candidate(D, E)
        with self.assertRaises(RuntimeError):
            release.choose_candidate("bad", None)

    def test_recovery_reuses_candidate_or_version_without_rebuild(self):
        for existing in ("candidate", "version"):
            r = FakeRelease()
            if existing == "version":
                del r.tags[r.candidate]
                r.tags[r.tag] = D
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "env"
                with patch.dict(os.environ, {"GITHUB_ENV": str(path)}), patch.object(release, "run", side_effect=AssertionError("rebuild")):
                    r.prepare()
                self.assertEqual(path.read_text(), "PUBLISHED_REF=" + IMAGE + "@" + D + "\n")

    def test_partial_version_publication_resumes_before_latest(self):
        r = FakeRelease()
        r.tags[r.tag] = D
        with patch.object(release, "run", side_effect=r.fake_run):
            r.finalize(D)
        self.assertEqual(r.events, [r.candidate, r.tag, "gh", "latest"])
        self.assertEqual(r.tags["latest"], D)
        self.assertEqual(r.source, SHA)

    def test_existing_release_is_idempotent(self):
        r = FakeRelease()
        r.tags[r.tag] = D
        r.source = SHA
        r.published = {"body": "Verified: " + IMAGE + "@" + D}
        with patch.object(release, "run", side_effect=AssertionError("recreate release")):
            r.finalize(D)
        self.assertEqual(r.events, [r.candidate, r.tag, "latest"])

    def test_release_failure_never_promotes(self):
        r = FakeRelease()
        with patch.object(release, "run", side_effect=RuntimeError("release creation failed")):
            with self.assertRaises(RuntimeError):
                r.finalize(D)
        self.assertNotIn("latest", r.tags)
        self.assertEqual(r.tags[r.tag], D)

    def test_conflicts_and_stale_main_never_promote(self):
        for kind in ("version", "source", "release", "missing_version", "stale", "verified"):
            r = FakeRelease()
            if kind == "version":
                r.tags[r.tag] = E
            elif kind == "source":
                r.source = OTHER
            elif kind == "release":
                r.source = SHA
                r.tags[r.tag] = D
                r.published = {"body": IMAGE + "@" + E}
            elif kind == "missing_version":
                r.source = SHA
                r.published = {"body": IMAGE + "@" + D}
            elif kind == "stale":
                r.is_current = False
            with patch.object(release, "run", side_effect=AssertionError("unexpected command")):
                with self.assertRaises(RuntimeError, msg=kind):
                    r.finalize(E if kind == "verified" else D)
            self.assertEqual(r.events, [])
            self.assertNotIn("latest", r.tags)

    def test_manifest_absence_must_be_explicit(self):
        self.assertTrue(release.manifest_missing(b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'))
        for body in (b"", b"not json", b'{"errors":[{"code":"UNAUTHORIZED"}]}', b'{"errors":[{"code":"NAME_UNKNOWN"}]}'):
            self.assertFalse(release.manifest_missing(body))


if __name__ == "__main__":
    unittest.main()
