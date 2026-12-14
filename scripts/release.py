"""Fail-closed release coordination for the public GHCR image.

Only authenticated MANIFEST_UNKNOWN and GitHub release 404 mean absence.
The immutable candidate is reused and reverified on every retry.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def choose_candidate(candidate, version_digest):
    """Reject conflicting immutable artifacts; otherwise reuse either one."""
    for digest in (candidate, version_digest):
        require(digest is None or DIGEST.fullmatch(digest), "invalid digest")
    require(not candidate or not version_digest or candidate == version_digest,
            "candidate and version digest conflict")
    return candidate or version_digest


def validate_release(release, source_sha, sha, image, digest):
    if release is None:
        require(source_sha is None or source_sha == sha, "source tag conflict")
        return
    require(source_sha == sha, "published release source tag conflict")
    require(not release.get("draft") and not release.get("prerelease"),
            "unexpected release state")
    refs = re.findall(re.escape(image) + r"@(sha256:[0-9a-f]{64})(?![0-9a-f])",
                      release.get("body") or "")
    require(set(refs) == {digest}, "published release digest conflict")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward bearer or Basic credentials to a redirect.
        raise RuntimeError("unexpected HTTP redirect")


def request(url, headers, missing=None):
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, headers=headers), timeout=30) as r:
            body = r.read(4 * 1024 * 1024 + 1)
            require(len(body) <= 4 * 1024 * 1024, "metadata response exceeds limit")
            return body, r.headers
    except urllib.error.HTTPError as e:
        if e.code == 404 and missing and missing(e.read(65536)):
            return None, None
        raise RuntimeError(f"metadata request failed: HTTP {e.code}") from None


def manifest_missing(body):
    try:
        return any(e.get("code") == "MANIFEST_UNKNOWN"
                   for e in json.loads(body).get("errors", []))
    except (ValueError, AttributeError, TypeError):
        return False


class Release:
    def __init__(self):
        self.repo = os.environ["GITHUB_REPOSITORY"]
        self.image = os.environ["IMAGE"]
        self.sha = os.environ["GITHUB_SHA"]
        self.version = Path("VERSION").read_text().strip()
        require(self.image == "ghcr.io/" + self.repo.lower(), "unexpected image")
        require(COMMIT.fullmatch(self.sha) and VERSION.fullmatch(self.version),
                "invalid release identity")
        self.tag = "v" + self.version
        self.candidate = "sha-" + self.sha
        self.token = os.environ["GH_TOKEN"]
        self.bearer = None

    def current(self):
        return run("git", "ls-remote", "origin", "refs/heads/main").split() == [
            self.sha, "refs/heads/main"]

    def source_sha(self):
        ref = "refs/tags/" + self.tag
        rows = run("git", "ls-remote", "origin", ref, ref + "^{}").splitlines()
        refs = dict((r.split()[1], r.split()[0]) for r in rows)
        return refs.get(ref + "^{}", refs.get(ref))

    def github_release(self):
        url = "https://api.github.com/repos/" + self.repo + "/releases/tags/" + self.tag
        body, _ = request(url, {"Authorization": "Bearer " + self.token,
                                "Accept": "application/vnd.github+json"},
                          missing=lambda _: True)
        return json.loads(body) if body is not None else None

    def manifest(self, tag):
        if self.bearer is None:
            query = urllib.parse.urlencode({"service": "ghcr.io",
                                            "scope": "repository:" + self.repo.lower() + ":pull"})
            auth = base64.b64encode((os.environ["GITHUB_ACTOR"] + ":" + self.token).encode()).decode()
            body, _ = request("https://ghcr.io/token?" + query, {"Authorization": "Basic " + auth})
            self.bearer = json.loads(body)["token"]
        body, headers = request("https://ghcr.io/v2/" + self.repo.lower() + "/manifests/" + tag,
                                {"Authorization": "Bearer " + self.bearer, "Accept": ACCEPT},
                                missing=manifest_missing)
        if body is None:
            return None
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        require(headers.get("Docker-Content-Digest") == digest, "registry digest mismatch")
        if DIGEST.fullmatch(tag):
            require(digest == tag, "requested digest mismatch")
        return digest

    def ref(self, digest):
        return self.image + "@" + digest

    def ensure_tag(self, tag, digest, mutable=False):
        require(self.current(), "main advanced; refusing tag update")
        existing = self.manifest(tag)
        if existing == digest:
            return
        require(mutable or existing is None, "immutable registry tag conflict")
        run("docker", "buildx", "imagetools", "create", "--tag",
            self.image + ":" + tag, self.ref(digest))
        require(self.manifest(tag) == digest, "tag verification failed")

    def prepare(self):
        require(self.current(), "main advanced; refusing stale publication")
        source = self.source_sha()
        require(source is None or source == self.sha, "source tag already belongs to another commit; bump VERSION")
        release = self.github_release()
        candidate = self.manifest(self.candidate)
        version = self.manifest(self.tag)
        digest = choose_candidate(candidate, version)
        if release is not None:
            require(digest is not None and version == digest,
                    "published release is missing its version image")
            validate_release(release, source, self.sha, self.image, digest)
        if digest is None:
            require(self.current(), "main advanced before candidate build")
            run("docker", "buildx", "create", "--name", "komodo-publisher",
                "--driver", "docker-container", "--use")
            metadata = str(Path(os.environ["RUNNER_TEMP"]) / "image.json")
            run("docker", "buildx", "build", "--platform", "linux/amd64,linux/arm64",
                "--label", "org.opencontainers.image.version=" + self.version,
                "--label", "org.opencontainers.image.source=" + os.environ["GITHUB_SERVER_URL"] + "/" + self.repo,
                "--label", "org.opencontainers.image.revision=" + self.sha,
                "--label", "org.opencontainers.image.description=MCP server for Komodo Core",
                "--provenance=false", "--metadata-file", metadata,
                "--tag", self.image + ":" + self.candidate, "--push", ".")
            digest = json.loads(Path(metadata).read_text())["containerimage.digest"]
            require(DIGEST.fullmatch(digest) and self.manifest(self.candidate) == digest,
                    "candidate build digest mismatch")
        elif candidate is None:
            # Do not rebuild or recreate a missing candidate yet; the recovered
            # version digest must pass the runtime and scan gates first.
            pass
        require(self.manifest(digest) == digest, "candidate digest unavailable")
        with open(os.environ["GITHUB_ENV"], "a") as f:
            f.write("PUBLISHED_REF=" + self.ref(digest) + "\n")
        print("Candidate selected for verification:", self.ref(digest))

    def finalize(self, digest):
        require(DIGEST.fullmatch(digest), "invalid verified digest")
        require(self.current(), "main advanced; refusing stale promotion")
        source = self.source_sha()
        release = self.github_release()
        candidate = self.manifest(self.candidate)
        version = self.manifest(self.tag)
        require(choose_candidate(candidate, version) == digest, "verified artifact changed")
        validate_release(release, source, self.sha, self.image, digest)
        if release is not None:
            require(version == digest, "published release version digest missing")
        self.ensure_tag(self.candidate, digest)
        self.ensure_tag(self.tag, digest)
        if release is None:
            require(self.current(), "main advanced before release creation")
            require(self.source_sha() in (None, self.sha), "source tag conflict")
            run("gh", "release", "create", self.tag, "--repo", self.repo,
                "--target", self.sha, "--title", self.tag,
                "--notes", "Verified multi-platform image: " + self.ref(digest) +
                ". Native AMD64 and ARM64 runtime smoke tests and exact platform vulnerability scans passed.")
        release = self.github_release()
        require(release is not None, "release not visible after publication")
        validate_release(release, self.source_sha(), self.sha, self.image, digest)
        require(self.manifest(self.tag) == digest, "version image changed before promotion")
        self.ensure_tag("latest", digest, mutable=True)
        print("Published and promoted:", self.ref(digest))


def main():
    release = Release()
    if sys.argv[1:] == ["prepare"]:
        release.prepare()
    elif sys.argv[1:] == ["finalize"]:
        ref = os.environ["PUBLISHED_REF"]
        require(ref.startswith(release.image + "@"), "unexpected verified reference")
        release.finalize(ref.split("@", 1)[1])
    else:
        raise RuntimeError("expected prepare or finalize")


if __name__ == "__main__":
    main()
