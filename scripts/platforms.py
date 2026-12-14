"""Resolve the two exact runtime manifests from a digest-pinned OCI index."""
import json
import sys

from release import DIGEST, require

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
ARCHES = {"amd64", "arm64"}


def platform_digests(index):
    require(isinstance(index, dict) and index.get("schemaVersion") == 2
            and index.get("mediaType") in INDEX_TYPES, "expected OCI image index")
    descriptors = index.get("manifests")
    require(isinstance(descriptors, list) and len(descriptors) == 2,
            "expected exactly two runtime platform descriptors")
    result = {}
    for descriptor in descriptors:
        require(isinstance(descriptor, dict) and descriptor.get("mediaType") in MANIFEST_TYPES,
                "expected runtime image manifest")
        platform = descriptor.get("platform")
        require(isinstance(platform, dict) and platform.get("os") == "linux",
                "expected Linux runtime platform")
        arch = platform.get("architecture")
        digest = descriptor.get("digest")
        require(arch in ARCHES and arch not in result, "missing or duplicate architecture")
        require(platform.get("variant", "") in (("", "v1") if arch == "amd64" else ("", "v8")),
                "unexpected architecture variant")
        require(isinstance(digest, str) and DIGEST.fullmatch(digest)
                and digest not in result.values(), "invalid or duplicate runtime digest")
        result[arch] = digest
    require(set(result) == ARCHES, "incomplete platform set")
    return result


if __name__ == "__main__":
    require(len(sys.argv) == 2 and sys.argv[1] in ARCHES, "expected amd64 or arm64")
    print(platform_digests(json.load(sys.stdin))[sys.argv[1]])
