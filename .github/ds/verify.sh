#!/usr/bin/env bash
# Run in a disposable checkout without repository or publishing credentials.
set -euo pipefail
out="$RUNNER_TEMP/results"
mkdir -p "$out"
export GOWORK=off
trap 'printf "%s\n" "$phase" > "$out/interrupted"' ERR
phase=setup

retry() {
  local delay
  for delay in 5 10 20; do
    "$@" && return 0
    sleep "$delay"
  done
  "$@"
}

echo "Installing web dependencies for $PART"
(
  cd web
  retry bun install --frozen-lockfile
)
phase=web
if [[ "$PART" != go ]]; then
  (cd web && python3 "$RUNNER_TEMP/shards.py")
  printf '%s\n' "$DS_SHA" > "$out/verified"
  exit 0
fi

# The root Go module embeds web/dist. Build it here without waiting for Vitest.
echo "Checking types and building embedded assets"
(
  cd web
  bun run typecheck
  VITE_REACT_APP_VERSION="$DS_TAG" VITE_DS_REVISION="$DS_SHA" bun run build
)
test -s web/dist/index.html
for module in . relaykit tokenkit pluginkit; do
  phase=dependencies
  echo "::group::Go module $module"
  echo "Downloading dependencies"
  (cd "$module" && retry go mod download)
  phase=go
  (
    cd "$module"
    echo "Running go vet"
    go vet ./...
    echo "Building packages"
    go build ./...
    echo "Running package tests"
    # Same module boundaries as make test, plus the root package with real assets.
    go test -count=1 -json ./... > "$out/${module/./root}.jsonl" || {
      tail -n 40 "$out/${module/./root}.jsonl"
      exit 1
    }
  )
  echo "::endgroup::"
done
printf '%s\n' "$DS_SHA" > "$out/verified"
