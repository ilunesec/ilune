#!/usr/bin/env bash
# Starts the scanner that runs beside the control plane, after asking for what it needs.
# Runs on bash 3.2, so that it works on macOS.
set -euo pipefail
# A trace (bash -x) would print the secrets.
set +x
umask 077

root=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
dir="$root/deploy/scanner"
config="$dir/ilune.yaml"
env_file="$root/deploy/.env"
compose_file="$root/deploy/compose.yaml"
identifier='^[A-Za-z_][A-Za-z0-9_]*$'
file_settings='certificate_file|private_key_file|credentials_file|token_file|ca_file'
answer=""
tmp=""

# An interrupted write leaves the old file whole, and no copy of a secret beside it.
trap '[ -z "$tmp" ] || rm -f "$tmp"' EXIT
# bash 3.2 leaves the terminal's echo off when it is stopped at a hidden prompt.
trap '[ ! -t 0 ] || stty echo; exit 130' INT TERM HUP

usage() {
  cat <<'EOF'
Start the Ilune scanner beside the control plane.

  ./deploy/scanner/start.sh <file>          use <file> as the scanner's ilune.yaml
  ./deploy/scanner/start.sh                 ask for what ilune.yaml names and is missing
  ./deploy/scanner/start.sh --replace NAME  ask again for the secret in the variable NAME
  ./deploy/scanner/start.sh --help          show this help

Secrets are hidden while you type. They are saved in deploy/scanner/, readable only by you.
EOF
}

say() { printf '%s\n' "$*" >&2; }

die() {
  say "start.sh: $*"
  exit 1
}

compose() {
  docker compose -f "$compose_file" -f "$root/deploy/compose.build.yaml" --profile scanner "$@"
}

check_ready() {
  local file
  [ "$(id -u)" -ne 0 ] ||
    die "the scanner must not run as root. Run this as your own user, without sudo."
  command -v docker >/dev/null || die "docker is not installed. Install Docker, then try again."
  docker compose version >/dev/null 2>&1 ||
    die "'docker compose' does not work. Install Docker Compose, then try again."
  docker info >/dev/null 2>&1 ||
    die "cannot reach Docker. Start it, check that your user can use it, then try again."
  [ -f "$env_file" ] ||
    die "Ilune is not installed yet: there is no deploy/.env. See docs/get-started/install.md."
  # Docker creates a folder where a file that it mounts is missing.
  for file in "$config" "$dir/token" "$dir/scanner.env"; do
    [ ! -d "$file" ] || die "$file is a folder, not a file. Remove it, then try again."
  done
}

# Prints a YAML file without its comments. A # inside quotes is not a comment.
uncommented() {
  awk '{
    quote = ""; previous = " "
    for (i = 1; i <= length($0); i++) {
      c = substr($0, i, 1)
      if (quote != "") { if (c == quote) quote = "" }
      else if ((c == "\"" || c == "\047") && previous ~ /[[:space:]{[,:]/) quote = c
      else if (c == "#" && previous ~ /[[:space:]]/) { $0 = substr($0, 1, i - 1); break }
      previous = c
    }
    print
  }' "$1"
}

# Prints "key value" for each setting in file $1 whose key matches $2, in block or {flow} style.
settings() {
  local key="(^|[{,[:space:]])[\"']?($2)[\"']?[[:space:]]*:[[:space:]]*"
  local value="(\"[^\"]*\"|'[^']*'|[^]\"'{},[:space:]][^]},]*)"
  uncommented "$1" | { grep -oE "$key$value" || true; } |
    sed -E "s/^[{,[:space:]]*[\"']?([a-z_]+)[\"']?[[:space:]]*:[[:space:]]*/\\1 /
      s/[[:space:]]+\$//
      s/ [\"'](.*)[\"']\$/ \\1/"
}

# Prints each variable that file $1 names, once. "!" stands for a secret_env that is not a
# variable's name, because it may be the secret itself. ILUNE_TOKEN comes from the token file.
variables() {
  {
    settings "$1" secret_env |
      awk '{ sub(/^[^ ]* /, ""); print (/^[A-Za-z_][A-Za-z0-9_]*$/ ? $0 : "!") }'
    uncommented "$1" | { grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*\}' || true; } |
      tr -d '{}$' | { grep -vx ILUNE_TOKEN || true; }
  } | awk '!seen[$0]++'
}

# Prints "key path" for each file that file $1 names, each path once.
files() {
  settings "$1" "$file_settings" |
    awk '{ path = $0; sub(/^[^ ]* /, "", path) } !seen[path]++'
}

# The container sees only deploy/scanner/secrets/, as /etc/ilune/secrets/.
check_files() {
  local key path
  while read -r key path <&3; do
    case "$path/" in
    *'$'* | */../* | *//*) ;;
    /etc/ilune/secrets/?*) continue ;;
    esac
    die "$key is $path, which the container cannot read. Set it to /etc/ilune/secrets/<file>" \
      "in ilune.yaml, and this script copies your file there."
  done 3< <(files "$1")
}

# Reads one line into answer without showing it. Without a terminal, it reads the next line of
# standard input.
read_hidden() {
  printf '%s ' "$1" >&2
  answer=""
  IFS= read -rs answer || [ -n "$answer" ] || die "there is no answer to read."
  printf '\n' >&2
}

# Reads one line that may be shown, such as a path. Without -r, a path that was dragged into the
# terminal loses its backslashes.
read_shown() {
  printf '%s ' "$1" >&2
  answer=""
  # shellcheck disable=SC2162
  read answer || [ -n "$answer" ] || die "there is no answer to read."
  [ -t 0 ] || printf '\n' >&2
}

# Asks for the secret $1. If $2 is set, a value is saved already, and Enter keeps it: the
# function then returns 1.
ask_secret() {
  local prompt="$1:"
  [ -z "$2" ] || prompt="$1 is saved. Press Enter to keep it, or paste a new one:"
  while true; do
    read_hidden "$prompt"
    [ -z "$answer" ] || return 0
    [ -z "$2" ] || return 1
    [ -t 0 ] || die "$1 cannot be empty."
    say "$1 cannot be empty."
  done
}

# Writes go to a temporary file beside the target, which then takes its place.
begin() { tmp=$(mktemp "$1.XXXXXX"); }

commit() {
  mv -f "$tmp" "$1"
  tmp=""
}

set_token() {
  ask_secret "Scanner token" "$1" || return 0
  begin "$dir/token"
  printf '%s\n' "$answer" >"$tmp"
  commit "$dir/token"
}

# The pattern for the line that sets the variable $1 in an env file.
assignment() { printf '^[[:space:]]*(export[[:space:]]+)?%s[[:space:]]*=' "$1"; }

is_saved() {
  [ -f "$dir/scanner.env" ] &&
    { grep -E "$(assignment "$1")" "$dir/scanner.env" || true; } | tail -n 1 |
    grep -qvE "$(assignment "$1")[[:space:]]*(\"\"|'')?([[:space:]]+#.*|[[:space:]]*)\$"
}

set_variable() {
  local escaped
  ask_secret "$1" "$2" || return 0
  # In double quotes, Compose reads \\, \" and \$ as the character alone. The value goes through
  # a pipe, never an argument, which other users could see in the process list.
  escaped=$(printf '%s' "$answer" | LC_ALL=C sed 's/[\\"$]/\\&/g')
  begin "$dir/scanner.env"
  if [ -f "$dir/scanner.env" ]; then
    grep -vE "$(assignment "$1")" "$dir/scanner.env" >"$tmp" || [ $? -eq 1 ]
  fi
  printf '%s="%s"\n' "$1" "$escaped" >>"$tmp"
  commit "$dir/scanner.env"
}

# Asks where the file for setting $1 is, and copies it to secrets/$2. If $3 is set, the file is
# there already, and Enter keeps it.
set_file() {
  local prompt="Where is the file for $1 ($2)?" path
  [ -z "$3" ] || prompt="secrets/$2 is saved. Press Enter to keep it, or give a new file's path:"
  while true; do
    read_shown "$prompt"
    [ -n "$answer" ] || [ -z "$3" ] || return 0
    path=${answer#\'}
    path=${path%\'}
    case "$path" in \~/*) path="$HOME/${path#??}" ;; esac
    [ -f "$path" ] && [ -r "$path" ] && [ -s "$path" ] && break
    [ -t 0 ] || die "there is no readable file for $1 at that path."
    say "There is no readable file at that path."
  done
  mkdir -p "$(dirname "$dir/secrets/$2")"
  begin "$dir/secrets/$2"
  cat "$path" >"$tmp"
  commit "$dir/secrets/$2"
}

# Asks for the token, variables and files that the configuration $1 needs. With $2 set to "new",
# it also offers to replace what is saved; otherwise it asks only for what is missing.
collect() {
  local name key path saved
  saved=""
  [ ! -s "$dir/token" ] || saved=yes
  [ -n "$saved" ] && [ "$2" != new ] || set_token "$saved"
  for name in $(variables "$1"); do
    saved=""
    ! is_saved "$name" || saved=yes
    [ -n "$saved" ] && [ "$2" != new ] || set_variable "$name" "$saved"
  done
  while read -r key path <&3; do
    path=${path#/etc/ilune/secrets/}
    saved=""
    [ ! -s "$dir/secrets/$path" ] || saved=yes
    [ -n "$saved" ] && [ "$2" != new ] || set_file "$key" "$path" "$saved"
  done 3< <(files "$1")
  if [ -n "$(settings "$1" token_env)" ]; then
    say "Note: token_env names a token that a CI platform issues. This script does not ask for it."
  fi
}

check_config() {
  local key names="secret_env|$file_settings"
  # YAML allows the value on the next line, but settings reads one line at a time.
  key=$(uncommented "$1" |
    sed -nE "s/^(.*[{,[:space:]])?[\"']?($names)[\"']?[[:space:]]*:[[:space:]]*\$/\\2/p" |
    head -n 1)
  [ -z "$key" ] ||
    die "$key in ilune.yaml has no value on its line. Put the value on the same line."
  case "$(variables "$1")" in
  *'!'*)
    die "a secret_env in ilune.yaml is not a variable's name, such as ENTRA_CLIENT_SECRET." \
      "Put the name there, not the secret."
    ;;
  esac
  check_files "$1"
}

replace() {
  local names
  names=$(variables "$config")
  if ! [[ $1 =~ $identifier ]] || ! grep -qxF "$1" <<<"$names"; then
    [ -n "$names" ] || die "ilune.yaml names no variables, so there is nothing to replace."
    die "ilune.yaml does not use that name. It uses: $(printf '%s' "$names" | tr '\n' ' ')"
  fi
  set_variable "$1" ""
}

# Uses the file $1 as ilune.yaml. It replaces a different one only after asking.
new_config() {
  [ -f "$1" ] && [ -r "$1" ] || die "there is no readable file at $1."
  check_config "$1"
  if [ -f "$config" ] && ! cmp -s "$1" "$config"; then
    read_shown "deploy/scanner/ilune.yaml is different from that file. Replace it? [y/N]"
    case "$answer" in
    y | Y | yes) ;;
    *) die "kept your ilune.yaml. Run start.sh with no file to use it." ;;
    esac
  fi
  collect "$1" new
  begin "$config"
  cat "$1" >"$tmp"
  commit "$config"
}

# The container reads files that only their owner can read, so it must run as that owner.
set_scanner_user() {
  local user
  [ "$(id -u)" -ne 1000 ] || return 0
  ! grep -qE "$(assignment ILUNE_SCANNER_USER)" "$env_file" || return 0
  user="$(id -u):$(id -g)"
  begin "$env_file"
  {
    cat "$env_file"
    [ -z "$(tail -c 1 "$env_file")" ] || echo
    printf 'ILUNE_SCANNER_USER=%s\n' "$user"
  } >"$tmp"
  commit "$env_file"
  say "Added ILUNE_SCANNER_USER=$user to deploy/.env, so the scanner can read its files."
}

# Compose builds the image from this checkout if it is missing. These name that build, as
# docs/operate/upgrade.md does.
name_version() {
  local version
  [ -z "${ILUNE_VERSION:-}" ] || return 0
  version=$(git -C "$root" describe --tags --always --dirty 2>/dev/null) || return 0
  ILUNE_VERSION=$version
  ILUNE_COMMIT=$(git -C "$root" rev-parse HEAD)
  ILUNE_COMMIT_DATE=$(TZ=UTC git -C "$root" log -1 --format=%cd \
    --date=format-local:%Y-%m-%dT%H:%M:%SZ)
  export ILUNE_VERSION ILUNE_COMMIT ILUNE_COMMIT_DATE
}

start() {
  name_version
  compose run --rm --no-deps -T ilune-scanner validate --config /etc/ilune/ilune.yaml \
    </dev/null || die "the scanner was not started. The message above says why."
  compose up -d --no-deps --force-recreate ilune-scanner ||
    die "the scanner did not start. The message above says why."
  say "The scanner started. To see its logs:"
  say "  docker compose -f \"$compose_file\" logs -f ilune-scanner"
}

main() {
  case "$#:${1:-}" in
  1:--help)
    usage
    return
    ;;
  0: | 2:--replace) ;;
  1:-*)
    usage >&2
    exit 2
    ;;
  1:?*) ;;
  *)
    usage >&2
    exit 2
    ;;
  esac
  check_ready
  mkdir -p "$dir/secrets"
  chmod 700 "$dir/secrets"
  if [ "$#" -eq 1 ]; then
    new_config "$1"
  else
    [ -f "$config" ] ||
      die "there is no deploy/scanner/ilune.yaml yet. Give the file: start.sh <file>."
    check_config "$config"
    if [ "$#" -eq 2 ]; then
      replace "$2"
    else
      collect "$config" missing
    fi
  fi
  set_scanner_user
  start
}

main "$@"
