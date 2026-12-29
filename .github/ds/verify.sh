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
    # Go caches whole packages. perf_metrics opens its database through model.InitDB.
    packages=$(go list -f '{{.ImportPath}} {{.TestImports}} {{.XTestImports}}' ./...)
    cached=()
    database=()
    while read -r package imports; do
      if [[ $package == */model || $package == */pkg/perf_metrics ||
            $imports == *gorm.io/* || $imports == *database/sql* || $imports == *github.com/glebarez/sqlite* ]]; then
        database+=("$package")
      else
        cached+=("$package")
      fi
    done <<< "$packages"

    report="$out/${module/./root}.jsonl"
    : > "$report"
    failed=0
    if (( ${#cached[@]} )); then
      go test -json "${cached[@]}" >> "$report" || failed=1
    fi
    if (( ${#database[@]} )); then
      go test -count=1 -json "${database[@]}" >> "$report" || failed=1
    fi
    if (( failed )); then
      tail -n 40 "$report"
      exit 1
    fi
  )
  echo "::endgroup::"
done
printf '%s\n' "$DS_SHA" > "$out/verified"
