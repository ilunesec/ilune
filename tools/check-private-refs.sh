#!/usr/bin/env bash
# Fails when a tracked file points readers at something only the maintainers can open: a requirement
# ID of the private specification (such as API-7 or SCN-11), a decision-log ID (such as D130), a
# numbered decision record, a specification section (such as §16.1) or a bare issue number (such as
# #172). An issue number says nothing to a reader who cannot open the issue, and points at a
# different one if the repository moves. Comments and docs state the rule in words instead. A link
# to a public issue is fine.
# tools/private-refs-allow.txt lists the files that may show such text, such as the style guide with
# its own examples. This script and its test may show it too. Binary files are skipped. So are
# dependency checksums and lockfiles, because their base64 hashes can contain text that looks like
# an ID. Run it from the repository root. It reads the files git tracks.
set -euo pipefail

allow=tools/private-refs-allow.txt
# POSIX character classes stand in for \b, which git grep -E does not support everywhere.
families='API|ARC|CLI|CON|COV|CRD|DOM|FND|HIS|ING|JOB|NFR|OPS|REC|RUN|SCH|SCN|SCP|SDK|SEC'
pattern="(^|[^[:alnum:]_])($families)-[0-9]+"
pattern+="|(^|[^[:alnum:]_])D[0-9]{2,3}([^[:alnum:]_]|$)"
pattern+="|§ ?[0-9]|[Dd]ecision [0-9]{4}"
# A quote does not end the number, so a run's name in a test, such as "Run #41", does not match.
# A single digit is left out, because PKCS #1 and PKCS #8 are standards. Write PKCS#12 without a
# space. A Markdown link's text, such as [#123](https://...), does not match.
issue_number='(^|[[:space:]([/]|ilune)#[0-9]{2,5}([),.:;?!/[:space:]]|\]([^(]|$)|$)'

[[ -r "$allow" ]] || {
  echo "check-private-refs: cannot read $allow; run this from the repository root" >&2
  exit 2
}

excludes=(":(exclude)tools/check-private-refs.sh" ":(exclude)tools/check-private-refs.bats"
  ":(exclude,glob)**/go.sum" ":(exclude,glob)**/pnpm-lock.yaml"
  ":(exclude,glob)**/package-lock.json")
while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line%%#*}
  line=${line#"${line%%[![:space:]]*}"}
  line=${line%"${line##*[![:space:]]}"}
  [[ -z "$line" ]] && continue
  excludes+=(":(exclude,literal)$line")
done <"$allow"

# search PATTERN PATHSPEC... prints the matching lines. git grep exits 1 when nothing matches. Any
# other failure stops the run.
search() {
  local pattern=$1 status=0
  shift
  git -c core.quotepath=off grep -n -I -E -e "$pattern" -- . "$@" || status=$?
  ((status <= 1)) || return "$status"
}

# In a stylesheet or an SVG, #333 is a colour. The && matters: without it, a failed first search
# would pass unnoticed, because bash does not apply set -e inside a command substitution.
matches=$(search "$pattern" "${excludes[@]}" &&
  search "$issue_number" "${excludes[@]}" ":(exclude,glob)**/*.css" ":(exclude,glob)**/*.svg")
[[ -z "$matches" ]] && exit 0
printf '%s\n' "$matches" >&2
cat >&2 <<'EOF'

check-private-refs: the lines above cite a requirement or decision ID, a specification section
or an issue number, which a reader may not be able to open. State the rule or the reason in words
instead (docs/contribute/style.md). If a line shows such text on purpose, add its file to
tools/private-refs-allow.txt.
EOF
exit 1
