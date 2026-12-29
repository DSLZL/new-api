#!/usr/bin/env bash
set -euo pipefail
[[ "$(git rev-parse HEAD)" == "$DS_SHA" ]]
[[ "$(go env GOHOSTARCH)" == "$ARCH" ]]
printf '%s\n' "$DS_TAG" > VERSION
archive="$RUNNER_TEMP/$ARCH.tar"
cache=()
if [[ -n "${ACTIONS_RUNTIME_TOKEN:-}" && -n "${ACTIONS_RESULTS_URL:-}" ]]; then
  cache=(--cache-from "type=gha,version=2,scope=ds-$ARCH"
         --cache-to "type=gha,version=2,scope=ds-$ARCH,mode=max,ignore-error=true")
fi
# BuildKit derives in-toto subjects from image names even for local OCI exports.
for delay in 5 10 20 0; do
  if docker buildx build --platform "linux/$ARCH" --provenance=mode=max --sbom=true \
    "${cache[@]}" \
    --tag "ghcr.io/dslzl/new-api:$DS_TAG-$DS_SHA" \
    --build-arg "DS_REVISION=$DS_SHA" --label "org.opencontainers.image.revision=$DS_SHA" \
    --label "org.opencontainers.image.source=https://github.com/DSLZL/new-api" \
    --label "org.opencontainers.image.version=$DS_TAG" \
    --output "type=oci,dest=$archive" .; then
    break
  fi
  [[ "$delay" != 0 ]] || exit 1
  # Retry locally even if the remote cache could not be imported.
  cache=()
  sleep "$delay"
done
sudo apt-get update -qq
sudo apt-get install -y skopeo
python3 .github/ds/oci.py "$archive" "$ARCH" "$DS_SHA" "$DS_TAG" "$RUNNER_TEMP/layout"
skopeo copy "oci:$RUNNER_TEMP/layout:native" docker-daemon:ds-native:test
container=$(docker run --detach -p 127.0.0.1:31337:3000 ds-native:test)
trap 'docker rm -f "$container" > /dev/null' EXIT
# Docker can reset the forwarded connection until the app binds its port.
status="$RUNNER_TEMP/status.json"
deadline=$((SECONDS + 90))
while (( SECONDS < deadline )); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$container")" != true ]]; then
    echo "Container exited before readiness"
    docker inspect -f '{{.State.ExitCode}} {{.State.Error}}' "$container"
    exit 1
  fi
  if curl --silent --fail --max-time 4 -o "$status" http://127.0.0.1:31337/api/status; then
    jq -e --arg rev "$DS_SHA" --arg tag "$DS_TAG" \
      '.success and .data.version == $tag and .data.build_version == $tag and .data.build_revision == $rev' "$status"
    exit 0
  fi
  sleep 1
done
echo "Timed out waiting for /api/status"
exit 1
