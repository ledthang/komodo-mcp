"""Synthetic platform index tests, without registry access."""
import copy
import unittest

from platforms import platform_digests

A = "sha256:" + "a" * 64
B = "sha256:" + "b" * 64


def fixture():
    return {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": A, "platform": {"os": "linux", "architecture": "amd64"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": B, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
        ],
    }


class PlatformTests(unittest.TestCase):
    def test_exact_platforms(self):
        index = fixture()
        self.assertEqual(platform_digests(index), {"amd64": A, "arm64": B})
        index["manifests"].reverse()
        self.assertEqual(platform_digests(index), {"amd64": A, "arm64": B})

    def test_docker_manifest_list(self):
        index = fixture()
        index["mediaType"] = "application/vnd.docker.distribution.manifest.list.v2+json"
        for m in index["manifests"]:
            m["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
        self.assertEqual(platform_digests(index), {"amd64": A, "arm64": B})

    def test_reject_invalid_indexes(self):
        for change in ("missing", "extra", "duplicate_arch", "duplicate_digest",
                       "bad_digest", "wrong_os", "wrong_variant", "nested_index", "wrong_index"):
            index = fixture()
            rows = index["manifests"]
            if change == "missing":
                rows.pop()
            elif change == "extra":
                rows.append(copy.deepcopy(rows[0]))
            elif change == "duplicate_arch":
                rows[1]["platform"] = {"os": "linux", "architecture": "amd64"}
            elif change == "duplicate_digest":
                rows[1]["digest"] = A
            elif change == "bad_digest":
                rows[1]["digest"] = "sha256:bad"
            elif change == "wrong_os":
                rows[1]["platform"]["os"] = "windows"
            elif change == "wrong_variant":
                rows[1]["platform"]["variant"] = "v9"
            elif change == "nested_index":
                rows[1]["mediaType"] = index["mediaType"]
            elif change == "wrong_index":
                index["mediaType"] = rows[0]["mediaType"]
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                platform_digests(index)


if __name__ == "__main__":
    unittest.main()
