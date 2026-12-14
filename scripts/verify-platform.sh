#!/usr/bin/env bash
set -euo pipefail

: "${PUBLISHED_REF:?}" "${PLATFORM_ARCH:?}" "${IMAGE:?}" "${TRIVY_IMAGE:?}"
bash scripts/native-platform.sh "$PLATFORM_ARCH"
# The input is the immutable candidate index emitted by the prepare job.
[[ "$PUBLISHED_REF" == "$IMAGE"@sha256:* ]]
[[ "${PUBLISHED_REF##*@}" =~ ^sha256:[0-9a-f]{64}$ ]]
digest="$(docker buildx imagetools inspect --raw "$PUBLISHED_REF" |
  python3 scripts/platforms.py "$PLATFORM_ARCH")"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
platform_ref="$IMAGE@$digest"
docker pull --platform "linux/$PLATFORM_ARCH" "$platform_ref"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$platform_ref")" = "linux/$PLATFORM_ARCH"
docker image inspect --format '{{json .RepoDigests}}' "$platform_ref" |
  jq -e --arg ref "$platform_ref" 'index($ref) != null'
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$platform_ref")" = "$GITHUB_SHA"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$platform_ref")" = "$(cat VERSION)"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$platform_ref")" = "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
test "$(docker image inspect --format '{{.Config.User}}' "$platform_ref")" = 65532:65532

name="$(docker run -d --platform "linux/$PLATFORM_ARCH" --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1::8080 -e KOMODO_ADDRESS=https://core.invalid \
  -e KOMODO_LISTEN=0.0.0.0:8080 "$platform_ref")"
trap 'docker rm -f "$name" >/dev/null' EXIT
addr="$(docker port "$name" 8080/tcp)"
test "$(curl --fail --silent --show-error --retry 6 --retry-connrefused -o /dev/null -w '%{http_code}' "http://$addr/healthz")" = 204
test "$(curl --silent --show-error -o /dev/null -w '%{http_code}' "http://$addr/mcp")" = 401
# Save the same child manifest that was pulled and run, not the index or latest.
docker save "$platform_ref" -o "$RUNNER_TEMP/published-image.tar"
docker run --rm -v "$RUNNER_TEMP:/scan" "$TRIVY_IMAGE" image \
  --input /scan/published-image.tar --format cyclonedx --output /scan/published-sbom.json
docker run --rm -v "$RUNNER_TEMP:/scan" "$TRIVY_IMAGE" image \
  --input /scan/published-image.tar --severity HIGH,CRITICAL --exit-code 1 --ignore-unfixed
jq -n --arg index "$PUBLISHED_REF" --arg platform "$PLATFORM_ARCH" --arg manifest "$platform_ref" \
  --arg revision "$GITHUB_SHA" '{index: $index, platform: ("linux/" + $platform), manifest: $manifest, revision: $revision, native_runtime: true, vulnerability_scan: "passed"}' \
  > "$RUNNER_TEMP/platform-evidence.json"
printf 'Verified native linux/%s: %s (index %s)\n' "$PLATFORM_ARCH" "$platform_ref" "$PUBLISHED_REF" >> "$GITHUB_STEP_SUMMARY"
