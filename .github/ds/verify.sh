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

(
  cd web
  retry bun install --frozen-lockfile
)
phase=web
(
  cd web
  bun run typecheck
  bun run test --reporter=json --outputFile="$out/web.json"
  VITE_REACT_APP_VERSION="$DS_TAG" VITE_DS_REVISION="$DS_SHA" bun run build
)
test -s web/dist/index.html
for module in . relaykit tokenkit pluginkit; do
  phase=dependencies
  (cd "$module" && retry go mod download)
  phase=go
  (
    cd "$module"
    go vet ./...
    go build ./...
    # Same module boundaries as make test, plus the root package with real assets.
    go test -count=1 -json ./... > "$out/${module/./root}.jsonl" || {
      tail -n 40 "$out/${module/./root}.jsonl"
      exit 1
    }
  )
done
printf '%s\n' "$DS_SHA" > "$out/verified"
