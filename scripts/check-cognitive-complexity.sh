#!/usr/bin/env bash
# Fails when a change adds a Go function with a cognitive complexity above 15, or
# raises one that is above 15 already. SonarCloud reports go:S3776 from the same
# limit. A function that was above it before and did not get worse passes.
#
# golangci-lint cannot check this: --new-from-merge-base reports a function only
# when its "func" line changed, and --whole-files also reports the untouched
# functions of a changed file.
#
# Usage: scripts/check-cognitive-complexity.sh [base-ref]   (default: origin/main)
# Needs: go install github.com/uudashr/gocognit/cmd/gocognit@latest
#
# Test files are not checked. A function that has to stay complex gets a
# //gocognit:ignore comment with the reason.
set -euo pipefail

limit=15
base=$(git merge-base "${1:-origin/main}" HEAD)
cd "$(git rev-parse --show-toplevel)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/tree"
git archive "$base" | tar -x -C "$tmp/tree"

# Reads file names, prints complexity, file, function and line of each function.
measure() {
  { grep -v '_test\.go$' || true; } | tr '\n' '\0' |
    xargs -0 -r gocognit -f '{{.Complexity}}{{"\t"}}{{.Pos.Filename}}{{"\t"}}{{.FuncName}}{{"\t"}}{{.Pos.Line}}'
}

git ls-tree -r --name-only "$base" | { grep '\.go$' || true; } | (cd "$tmp/tree" && measure) >"$tmp/base"
git ls-files --cached --others --exclude-standard -- '*.go' | measure >"$tmp/head"

awk -F '\t' -v limit="$limit" '
  { dir = $2; sub(/[^\/]*$/, "", dir); key = dir SUBSEP $3 }
  FILENAME == ARGV[1] { if ($1 > before[key]) before[key] = $1; next }
  $1 > limit && $1 > before[key] {
    printf "%s:%s: cognitive complexity of %s is %d (limit %d, before: %s)\n",
      $2, $4, $3, $1, limit, key in before && before[key] ? before[key] : "new"
    failed = 1
  }
  END { exit failed }
' "$tmp/base" "$tmp/head"

echo "No function above cognitive complexity $limit was added or raised."
