#!/usr/bin/env bats
# Tests for tools/check-private-refs.sh. Each test builds a small git repository and runs the
# script in it.

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/tools" "$repo/pkg"
  cp "$BATS_TEST_DIRNAME/check-private-refs.sh" "$repo/tools/"
  cd "$repo"
  git init -q
  allow
}

# track FILE TEXT writes TEXT to FILE and tracks it.
track() {
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "$2" >"$1"
  git add "$1"
}

# allow writes the allow-list from the arguments, one path per argument.
allow() {
  printf '%s\n' "# test allow-list" "$@" >tools/private-refs-allow.txt
}

@test "passes a tree without private references" {
  track pkg/a.go "// Reconciliation is held when it would mark every record absent."
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "refuses a requirement ID of every family" {
  local family
  local families="API ARC CLI CON COV CRD DOM FND HIS ING JOB NFR OPS REC RUN SCH SCN SCP SDK
    SEC"
  for family in $families; do
    track "pkg/$family.go" "// Held back ($family-12)."
  done
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
  for family in $families; do
    [[ "$output" == *"pkg/$family.go:1:"* ]]
  done
}

@test "refuses a requirement ID at the start of a line" {
  track pkg/a.sql "SCN-11 waits for the scanner."
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
}

@test "refuses a decision ID and a section number" {
  track pkg/a.go "// Kept for the scheduler (D140)."
  track pkg/b.go "// Windows of §16.1."
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
  [[ "$output" == *"pkg/a.go:1:"* ]]
  [[ "$output" == *"pkg/b.go:1:"* ]]
  [[ "$output" == *"State the"* ]]
}

@test "refuses a bare issue number" {
  track pkg/a.go "// Retries of a call to the control plane (#172)."
  track pkg/b.go "// See ilune #193, which adds it."
  track pkg/c.yaml "# #817 limits it to secrets."
  track pkg/d.sql "-- Waits for #830"
  track pkg/e.go "// Waits for #815; the rest is done."
  track pkg/f.go "// See [#815]."
  track pkg/g.go "// Added in ilune#90."
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
  [[ "$output" == *"pkg/a.go:1:"* ]]
  [[ "$output" == *"pkg/b.go:1:"* ]]
  [[ "$output" == *"pkg/c.yaml:1:"* ]]
  [[ "$output" == *"pkg/d.sql:1:"* ]]
  [[ "$output" == *"pkg/e.go:1:"* ]]
  [[ "$output" == *"pkg/f.go:1:"* ]]
  [[ "$output" == *"pkg/g.go:1:"* ]]
}

@test "accepts a run number, a colour, an entity and a link to a public issue" {
  track pkg/a.test.tsx 'screen.getByRole("heading", { name: "Run #41" }); getByText("#12");'
  track pkg/b.css "a { background: linear-gradient(#000, #fff); color: #333 !important }"
  track pkg/c.html "it&#39;s"
  track pkg/d.go "// See https://github.com/golang/go/issues/1234 and golang/go#1234."
  track docs/a.md "See [#123](https://github.com/golang/go/issues/123)."
  track pkg/e.go "// Reads a PKCS #8 or PKCS#12 file."
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "accepts text that only looks like an ID" {
  track pkg/a.go 'var SECRET_KEY, XAPI-1, TLSv1, UTF-8, SHA-256, D3, D1234, AD130, D130x = 0'
  track pkg/b.css "color: #D130AB; grid-area: d130;"
  track pkg/c.go '// Use go test -D warnings; fixture key "0F1E2D3C-AAAA-BBBB-CCCC-000000000001".'
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "skips a file on the allow-list" {
  track docs/style.md "| Held back per REQ-12 (see D130). |"
  allow docs/style.md
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "refuses a numbered decision record" {
  track pkg/a.sql "-- Standard terms (decision 0004)."
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
  [[ "$output" == *"pkg/a.sql:1:"* ]]
}

@test "skips dependency checksums and lockfiles" {
  track go.sum "example.com/m v1.0.0 h1:ab/D130+cd="
  track tools/go.sum "example.com/m v1.0.0 h1:ab/D130+cd="
  track web/pnpm-lock.yaml "integrity: sha512-ab/D130+cd=="
  track tools/bats/package-lock.json '"integrity": "sha512-ab/D130+cd=="'
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "an indented allow-list entry still allows its file" {
  track docs/style.md "| Held back per REQ-12 (see D130). |"
  allow "  docs/style.md"
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "an allow-list entry may end with a comment" {
  track docs/style.md "| Held back per REQ-12 (see D130). |"
  allow "docs/style.md  # the style guide's bad example"
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "skips binary files" {
  printf 'font\0data (D130)\n' >pkg/font.woff2
  git add pkg/font.woff2
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "allow-list comments and blank lines allow nothing" {
  track docs/style.md "Held back (see D130)."
  allow "" "# docs/style.md" "pkg/other.md  # trailing comment"
  run tools/check-private-refs.sh
  [ "$status" -eq 1 ]
  [[ "$output" == *"docs/style.md:1:"* ]]
}

@test "checks only tracked files" {
  printf '%s\n' "// Held back (SCN-11)." >pkg/untracked.go
  run tools/check-private-refs.sh
  [ "$status" -eq 0 ]
}

@test "fails when git cannot search" {
  GIT_DIR="$BATS_TEST_TMPDIR/missing" run tools/check-private-refs.sh
  [ "$status" -gt 1 ]
}

@test "fails clearly without the allow-list" {
  rm tools/private-refs-allow.txt
  run tools/check-private-refs.sh
  [ "$status" -eq 2 ]
  [[ "$output" == *"cannot read tools/private-refs-allow.txt"* ]]
}

# The commit hook runs these tests through tools/bats/run with the hook's GIT_INDEX_FILE set.
@test "the bats runner keeps a git hook's index out of the tests" {
  local hook_index="$BATS_TEST_TMPDIR/hook-index"
  printf '%s\n' '@test "adds a file in its own repository" {' \
    '  cd "$BATS_TEST_TMPDIR" && git init -q && touch f && git add f' \
    '}' >"$BATS_TEST_TMPDIR/fixture.bats"
  GIT_INDEX_FILE="$hook_index" run "$BATS_TEST_DIRNAME/bats/run" "$BATS_TEST_TMPDIR/fixture.bats"
  [ "$status" -eq 0 ]
  [ ! -e "$hook_index" ]
}
