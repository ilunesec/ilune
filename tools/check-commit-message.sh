#!/usr/bin/env bash
# Checks a commit message: a Conventional Commits 1.0.0 subject of at most 72 characters and a
# Signed-off-by line naming a person and an email. Runs as prek's commit-msg hook with the message
# file as its argument. With --strict, as CI runs it, merge and fixup subjects are refused too.
# With --title TITLE it checks a pull request title: the subject rules without the length limit,
# which is there for git's one-line views.
set -euo pipefail

types='build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test'
pattern="^($types)(\([a-z0-9][a-z0-9/_-]*\))?!?: [^ ].*$"
signoff='^Signed-off-by: [^<>[:space:]][^<>]* <[^<>@[:space:]]+@[^<>@[:space:]]+>[[:space:]]*$'
usage='usage: check-commit-message.sh [--strict] <commit message file> | --title <title>'

file=""
strict=false
case "${1:-}" in
--title) subject=${2:?$usage} ;;
--strict)
  strict=true
  file=${2:?$usage}
  ;;
*) file=${1:?$usage} ;;
esac
if [[ -n "$file" ]]; then
  subject=$(grep -v '^#' "$file" | head -n 1 || true)
fi

fail() {
  printf 'commit message: %s\n  subject: %s\n' "$1" "$subject" >&2
  printf '  expected: <type>(<optional scope>): <description>, such as\n' >&2
  printf '    fix(ingest): reap a stuck run before creating a new one\n' >&2
  printf '  types: %s\n' "${types//|/, }" >&2
  exit 1
}

if [[ -n "$file" ]]; then
  grep -Eq "$signoff" "$file" ||
    fail "no Signed-off-by line with a name and email; commit with git commit -s"
fi
# Locally, commits git or a tool writes for you keep their own subjects until they are squashed
# or merged. CI checks with --strict, so none of them reaches main.
if [[ -n "$file" && "$strict" == false ]]; then
  case "$subject" in
  "Merge "* | "fixup! "* | "squash! "* | "amend! "*) exit 0 ;;
  esac
fi
[[ "$subject" =~ $pattern ]] || fail "the subject is not a Conventional Commits subject"
if [[ -n "$file" ]] && ((${#subject} > 72)); then
  fail "the subject is ${#subject} characters; the limit is 72"
fi
