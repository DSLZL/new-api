#!/usr/bin/env bash
# Only localhost is writable. The disposable signing keys never leave this runner.
set -euo pipefail
export PYTHONPATH="$PWD/.github/ds"
cd "$RUNNER_TEMP"
image=127.0.0.1:5000/dslzl/new-api
prior=$(jq -er .head_sha previous.json)
[[ "$prior" =~ ^[0-9a-f]{40}$ && "$prior" != "$DS_SHA" ]]
registry=$(docker run -d -p 127.0.0.1:5000:5000 registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586)
trap 'docker compose -p ds-check down -v || true; docker rm -f "$registry" >/dev/null' EXIT

python3 - "$prior" <<'PY'
import os, sys
from pathlib import Path
from oci import assemble

for name, revision in (("rollback", sys.argv[1]), ("candidate", os.environ["DS_SHA"])):
    index, platforms = assemble(Path(name + "-oci"), Path(name), revision, os.environ["DS_TAG"])
    Path(name + ".digests").write_text("\n".join([index, *platforms]) + "\n")
PY

for build in rollback candidate; do
  skopeo copy --retry-times 3 --all --preserve-digests --dest-tls-verify=false \
    "oci:$build-oci:ds" "docker://$image:$build"
  index=$(head -n1 "$build.digests")
  skopeo copy --retry-times 3 --all --preserve-digests --src-tls-verify=false --src-no-creds \
    "docker://$image@$index" "oci:$build-pulled:verify"
  test "$(jq -r '.manifests[0].digest' "$build-pulled/index.json")" = "$index"
done

# No production key, OIDC permission or external transparency-log entry in this drill.
export COSIGN_PASSWORD
COSIGN_PASSWORD=$(openssl rand -hex 32)
cosign generate-key-pair --output-key-prefix rehearsal
cosign generate-key-pair --output-key-prefix unrelated
while read -r subject; do
  cosign sign --yes --key rehearsal.key --use-signing-config=false --new-bundle-format=false \
    --tlog-upload=false "$image@$subject"
  cosign verify --key rehearsal.pub --new-bundle-format=false --offline \
    --insecure-ignore-tlog=true "$image@$subject" >/dev/null
  if cosign verify --key unrelated.pub --new-bundle-format=false --offline \
       --insecure-ignore-tlog=true "$image@$subject" >/dev/null 2>&1; then
    echo "Unexpected acceptance of unrelated key"
    exit 1
  fi
  echo "Verified local signature and rejected unrelated key for $subject"
done < candidate.digests
unset COSIGN_PASSWORD
rm -f rehearsal.key unrelated.key

cat > compose.yaml <<'YAML'
services:
  new-api:
    image: ${DS_IMAGE}
    ports: ["127.0.0.1:31337:3000"]
    volumes: ["data:/data"]
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:3000/api/status"]
      interval: 3s
      timeout: 3s
      retries: 30
volumes:
  data:
YAML

export DS_IMAGE="$image@$(head -n1 rollback.digests)"
for phase in initial upgrade rollback; do
  expected="$prior"
  if [[ "$phase" == upgrade ]]; then
    expected="$DS_SHA"
    for alias in "$DS_TAG-${DS_SHA:0:9}" "$DS_TAG" latest; do
      skopeo copy --all --preserve-digests --src-tls-verify=false --dest-tls-verify=false \
        "docker://$image@$index" "docker://$image:$alias"
      actual=$(skopeo inspect --raw --tls-verify=false "docker://$image:$alias" | sha256sum)
      [[ "sha256:${actual%% *}" == "$index" ]]
    done
    DS_IMAGE="$image:latest"
  elif [[ "$phase" == rollback ]]; then
    DS_IMAGE="$image@$(head -n1 rollback.digests)"
  fi
  docker compose -p ds-check pull new-api
  docker compose -p ds-check up -d --no-deps --wait --wait-timeout 100 new-api
  curl -fsS http://127.0.0.1:31337/api/status |
    jq -e --arg rev "$expected" --arg tag "$DS_TAG" \
      '.success and .data.build_version == $tag and .data.build_revision == $rev'
  if [[ "$phase" == initial ]]; then
    docker compose -p ds-check exec -T new-api touch /data/rollback-probe
  else
    docker compose -p ds-check exec -T new-api test -f /data/rollback-probe
  fi
  echo "$phase healthy at $expected"
done
echo "Verified candidate index $index" >> "$GITHUB_STEP_SUMMARY"
