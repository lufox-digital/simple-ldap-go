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
# Test files are not checked. A function that has to stay complex gets the line
# //gocognit:ignore directly above its "func", and the reason in the comment above
# that line. Functions of one name in a directory (init, build tags) are compared
# in the order of their complexity.
set -euo pipefail

limit=15
ref=${1:-origin/main}
base=$(git merge-base "$ref" HEAD) || {
  echo "No common commit of $ref and HEAD: fetch the full history, or name another base." >&2
  exit 2
}
cd "$(git rev-parse --show-toplevel)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/tree"
git archive "$base" | tar -x -C "$tmp/tree"

# Reads file names separated by NUL, prints complexity, file, function and line of
# each function, the most complex first. A name in the index may have no file.
measure() {
  while IFS= read -r -d '' name; do
    if [[ $name == *.go && $name != *_test.go && -f $name ]]; then printf '%s\0' "$name"; fi
  done |
    xargs -0 -r gocognit -f '{{.Complexity}}{{"\t"}}{{.Pos.Filename}}{{"\t"}}{{.FuncName}}{{"\t"}}{{.Pos.Line}}' |
    sort -t $'\t' -k1,1nr
}

git ls-tree -r -z --name-only "$base" | (cd "$tmp/tree" && measure) >"$tmp/base"
git ls-files -z --cached --others --exclude-standard | measure >"$tmp/head"

awk -F '\t' -v limit="$limit" '
  { dir = $2; sub(/[^\/]*$/, "", dir); key = dir SUBSEP $3 }
  FILENAME == ARGV[1] { before[key, ++old[key]] = $1; next }
  { n = ++seen[key] }
  $1 > limit && $1 > before[key, n] + 0 {
    printf "%s:%s: cognitive complexity of %s is %d (limit %d, before: %s)\n",
      $2, $4, $3, $1, limit, n <= old[key] ? before[key, n] : "new"
    failed = 1
  }
  END { exit failed }
' "$tmp/base" "$tmp/head"

echo "No function above cognitive complexity $limit was added or raised."
