#!/usr/bin/env bats
# Tests for tools/check-commit-message.sh.

setup() {
  check="$BATS_TEST_DIRNAME/check-commit-message.sh"
  message="$BATS_TEST_TMPDIR/COMMIT_EDITMSG"
}

write() {
  printf '%s\n\nSigned-off-by: A Person <a@example.com>\n' "$1" >"$message"
}

@test "accepts a type, scope and description" {
  write 'fix(ingest): reap a stuck run before creating a new one'
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "accepts a subject without a scope, and a breaking change" {
  write 'feat!: drop the before cursor'
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "accepts a scope with a slash" {
  write 'docs(sdk/fetch): note the Retry-After cap'
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "refuses a plain subject" {
  write 'Reap a stuck run before creating a new one'
  run "$check" "$message"
  [ "$status" -eq 1 ]
  [[ "$output" == *"not a Conventional Commits subject"* ]]
}

@test "refuses an unknown type" {
  write 'feature: add batch scans'
  run "$check" "$message"
  [ "$status" -eq 1 ]
}

@test "refuses an empty description" {
  write 'fix: '
  run "$check" "$message"
  [ "$status" -eq 1 ]
}

@test "refuses an upper-case scope" {
  write 'fix(Ingest): reap a stuck run'
  run "$check" "$message"
  [ "$status" -eq 1 ]
}

@test "refuses a subject longer than 72 characters" {
  write "fix: $(printf 'a%.0s' {1..68})"
  run "$check" "$message"
  [ "$status" -eq 1 ]
  [[ "$output" == *"73 characters"* ]]
}

@test "accepts a subject of exactly 72 characters" {
  write "fix: $(printf 'a%.0s' {1..67})"
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "refuses a message without a sign-off" {
  printf 'fix: reap a stuck run\n' >"$message"
  run "$check" "$message"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Signed-off-by"* ]]
}

@test "ignores comment lines before the subject" {
  printf '# Please enter the commit message\nfix: reap a stuck run\n\nSigned-off-by: A <a@example.com>\n' >"$message"
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "lets a signed-off merge or fixup subject through locally" {
  write 'Merge branch main into feat/x'
  run "$check" "$message"
  [ "$status" -eq 0 ]
  write 'fixup! fix: reap a stuck run'
  run "$check" "$message"
  [ "$status" -eq 0 ]
}

@test "still asks a merge or fixup commit for a sign-off" {
  printf 'Merge branch main into feat/x\n' >"$message"
  run "$check" "$message"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Signed-off-by"* ]]
  printf 'fixup! fix: reap a stuck run\n' >"$message"
  run "$check" "$message"
  [ "$status" -eq 1 ]
}

@test "refuses merge and fixup subjects with --strict" {
  for subject in 'Merge branch main into feat/x' 'fixup! fix: reap a stuck run' \
    'squash! fix: reap a stuck run' 'amend! fix: reap a stuck run'; do
    write "$subject"
    run "$check" --strict "$message"
    [ "$status" -eq 1 ]
    [[ "$output" == *"not a Conventional Commits subject"* ]]
  done
}

@test "accepts a Conventional Commits subject with --strict" {
  write 'fix(ingest): reap a stuck run'
  run "$check" --strict "$message"
  [ "$status" -eq 0 ]
}

@test "refuses a sign-off without a name and email" {
  for trailer in 'Signed-off-by: ' 'Signed-off-by: A Person' 'Signed-off-by: <a@example.com>' \
    'Signed-off-by: A Person <not-an-email>'; do
    printf 'fix: reap a stuck run\n\n%s\n' "$trailer" >"$message"
    run "$check" "$message"
    [ "$status" -eq 1 ]
    [[ "$output" == *"Signed-off-by"* ]]
  done
}

@test "checks a pull request title without asking for a sign-off" {
  run "$check" --title "fix(ingest): reap a stuck run before creating a new one"
  [ "$status" -eq 0 ]
}

@test "accepts a pull request title longer than 72 characters" {
  run "$check" --title "build(deps): bump postgres from 18.6-alpine to 18.7-alpine in /deploy in the group"
  [ "$status" -eq 0 ]
}

@test "refuses a plain pull request title" {
  run "$check" --title "Reap a stuck run"
  [ "$status" -eq 1 ]
  [[ "$output" == *"not a Conventional Commits subject"* ]]
}

@test "refuses a merge-style pull request title" {
  run "$check" --title "Merge branch main into feat/x"
  [ "$status" -eq 1 ]
}
