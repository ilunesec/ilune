#!/usr/bin/env bats
# Tests for deploy/scanner/start.sh, run on a copy of it in a made-up checkout. A fake docker,
# first on PATH, logs each call and fails the step named in FAIL (info, validate or up). Shims log
# the arguments of the other programs, so a test can show that no secret is ever one of them.

bats_require_minimum_version 1.5.0

secret=SECRET-VALUE-MUST-NEVER-APPEAR

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  dir="$repo/deploy/scanner"
  bin="$BATS_TEST_TMPDIR/bin"
  mkdir -p "$dir" "$bin"
  cp "$BATS_TEST_DIRNAME/../deploy/scanner/start.sh" "$dir/"
  touch "$repo/deploy/compose.yaml" "$repo/deploy/compose.build.yaml"
  echo 'POSTGRES_PASSWORD=ci' >"$repo/deploy/.env"

  fake docker <<'EOF'
echo "$*" >>"$BATS_TEST_TMPDIR/docker.log"
case "$*" in
  info) [[ "${FAIL:-}" == info ]] && exit 1 ;;
  *" validate "*)
    if [[ "${FAIL:-}" == validate ]]; then
      echo "ilune.yaml is not valid: 1 error."
      exit 3
    fi
    ;;
  *" up "*) [[ "${FAIL:-}" == up ]] && exit 1 ;;
esac
exit 0
EOF
  fake id <<'EOF'
case "$1" in -u) echo "${FAKE_UID:-1000}" ;; -g) echo "${FAKE_GID:-1000}" ;; esac
EOF
  local tool
  for tool in awk cat grep sed tail tr mktemp mv; do
    fake "$tool" <<EOF
echo "$tool \$*" >>"\$BATS_TEST_TMPDIR/args.log"
if [[ "$tool" == mv && "\${FAIL:-}" == interrupt && "\${!#}" == */scanner.env ]]; then
  kill -TERM "\$PPID"
  exit 1
fi
exec "$(command -v "$tool")" "\$@"
EOF
  done
  export PATH="$bin:$PATH"
  unset ILUNE_VERSION
  cd "$BATS_TEST_TMPDIR" || return 1
}

fake() {
  {
    echo '#!/usr/bin/env bash'
    command cat
  } >"$bin/$1"
  chmod +x "$bin/$1"
}

# Runs the script, answering its questions with the given lines.
start() {
  local answers=()
  while [[ $# -gt 0 && "$1" != -- ]]; do
    answers+=("$1")
    shift
  done
  shift
  printf '%s\n' ${answers[@]+"${answers[@]}"} >answers
  run "$dir/start.sh" "$@" <answers
}

mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

block_config() {
  cat >"$1" <<'EOF'
server:
  url: "http://ilune-server:8080"
  token: "${ILUNE_TOKEN}"
sources:
  my-tenant:
    integration: "entra"
    credential:
      type: "client_secret"
      client_id: "made-up"
      secret_env: ENTRA_CLIENT_SECRET   # not secret_env: COMMENTED_OUT
    # secret_env: ALSO_COMMENTED_OUT
    name: "team #1"
  certificate:
    credential:
      type: "client_certificate"
      certificate_file: "/etc/ilune/secrets/entra.pem"
EOF
}

flow_config() {
  cat >"$1" <<'EOF'
sources:
  a: {name: "team #1", credential: {type: client_secret, secret_env: FLOW_SECRET}}
  b: {"credential": {"type": "vault_token", "secret_env":"JSON_SECRET"}, "ca_file": '/etc/ilune/secrets/ca/root.pem'}
  c:
    settings: {tenant_id: "${TENANT_ID}", other: x}
EOF
}

# A saved scanner: its configuration, token, secret and certificate.
saved_scanner() {
  block_config "$dir/ilune.yaml"
  mkdir -p "$dir/secrets"
  echo old-token >"$dir/token"
  printf 'KEPT=1\nENTRA_CLIENT_SECRET="old"\n' >"$dir/scanner.env"
  echo old-certificate >"$dir/secrets/entra.pem"
}

@test "a new scanner gets its configuration, token, secret and certificate, then starts" {
  block_config given.yaml
  echo certificate >my.pem
  start made-up-token "$secret" "$BATS_TEST_TMPDIR/my.pem" -- given.yaml
  [ "$status" -eq 0 ]
  cmp given.yaml "$dir/ilune.yaml"
  [ "$(cat "$dir/token")" = made-up-token ]
  [ "$(cat "$dir/scanner.env")" = "ENTRA_CLIENT_SECRET=\"$secret\"" ]
  [ "$(cat "$dir/secrets/entra.pem")" = certificate ]
  for file in ilune.yaml token scanner.env secrets/entra.pem; do
    [ "$(mode "$dir/$file")" = 600 ]
  done
  [ "$(mode "$dir/secrets")" = 700 ]
  [[ "$output" == *"The scanner started."* ]]
  [[ "$output" == *"logs -f ilune-scanner"* ]]
  [[ "$output" != *COMMENTED_OUT* ]]
  grep -q 'run --rm --no-deps -T ilune-scanner validate --config /etc/ilune/ilune.yaml$' \
    docker.log
  grep -q -- '--profile scanner up -d --no-deps --force-recreate ilune-scanner$' docker.log
}

# Until the first release there is no image to download, so every run and up needs both files.
@test "validates and starts with the file that builds from source" {
  saved_scanner
  start --
  [ "$status" -eq 0 ]
  local files='-f .*/deploy/compose\.yaml -f .*/deploy/compose\.build\.yaml --profile scanner'
  grep -q -- "$files run " docker.log
  grep -q -- "$files up " docker.log
}

@test "no secret reaches the output, a program's arguments or a trace" {
  block_config given.yaml
  echo certificate >my.pem
  printf '%s\n' "$secret" "$secret" my.pem >answers
  run bash -x "$dir/start.sh" given.yaml <answers
  [ "$status" -eq 0 ]
  [[ "$output" != *"$secret"* ]]
  # Without the shims, so that this search does not log the secret itself.
  PATH=${PATH#"$bin":} run ! grep -r "$secret" args.log docker.log
}

@test "finds the names in flow style, JSON style and \${VAR} references" {
  flow_config given.yaml
  echo ca >ca.pem
  start token one two three ca.pem -- given.yaml
  [ "$status" -eq 0 ]
  [ "$(cat "$dir/scanner.env")" = 'FLOW_SECRET="one"
JSON_SECRET="two"
TENANT_ID="three"' ]
  [ "$(cat "$dir/secrets/ca/root.pem")" = ca ]
}

@test "writes special characters so that Compose reads them unchanged" {
  saved_scanner
  value="  a\$b \${X} 'c' \"d\" e\\f\\ #g =h  "
  start "$value" -- --replace ENTRA_CLIENT_SECRET
  [ "$status" -eq 0 ]
  expected="ENTRA_CLIENT_SECRET=\"  a\\\$b \\\${X} 'c' \\\"d\\\" e\\\\f\\\\ #g =h  \""
  [ "$(tail -n 1 "$dir/scanner.env")" = "$expected" ]
}

@test "keeps what is saved when Enter is pressed" {
  saved_scanner
  cp "$dir/ilune.yaml" given.yaml
  start "" "" "" -- given.yaml
  [ "$status" -eq 0 ]
  [ "$(cat "$dir/token")" = old-token ]
  grep -q '^ENTRA_CLIENT_SECRET="old"$' "$dir/scanner.env"
  [ "$(cat "$dir/secrets/entra.pem")" = old-certificate ]
}

@test "replaces what is saved when something new is given" {
  saved_scanner
  cp "$dir/ilune.yaml" given.yaml
  echo new-certificate >new.pem
  start new-token new-secret "'$BATS_TEST_TMPDIR/new.pem'" -- given.yaml
  [ "$status" -eq 0 ]
  [ "$(cat "$dir/token")" = new-token ]
  [ "$(cat "$dir/scanner.env")" = 'KEPT=1
ENTRA_CLIENT_SECRET="new-secret"' ]
  [ "$(cat "$dir/secrets/entra.pem")" = new-certificate ]
}

@test "does not replace a different ilune.yaml without a yes" {
  saved_scanner
  cp "$dir/ilune.yaml" before.yaml
  flow_config given.yaml
  start "" -- given.yaml
  [ "$status" -eq 1 ]
  [[ "$output" == *"kept your ilune.yaml"* ]]
  cmp before.yaml "$dir/ilune.yaml"
  run ! grep -q ' up ' docker.log
}

@test "replaces a different ilune.yaml after a yes" {
  saved_scanner
  printf 'sources: {}\n' >given.yaml
  start y "" -- given.yaml
  [ "$status" -eq 0 ]
  cmp given.yaml "$dir/ilune.yaml"
}

@test "without a file, asks only for what is missing and restarts" {
  saved_scanner
  cat >>"$dir/ilune.yaml" <<'EOF'
  added:
    credential: {type: bearer_token, secret_env: ADDED_SECRET}
EOF
  start added-value --
  [ "$status" -eq 0 ]
  [ "$(cat "$dir/token")" = old-token ]
  [ "$(cat "$dir/scanner.env")" = 'KEPT=1
ENTRA_CLIENT_SECRET="old"
ADDED_SECRET="added-value"' ]
  [[ "$output" != *"Scanner token"* ]]
  [[ "$output" != *ENTRA_CLIENT_SECRET* ]]
  grep -q -- '--force-recreate ilune-scanner$' docker.log
}

@test "asks for a secret whose saved value is empty, also with a comment after it" {
  local line
  block_config "$dir/ilune.yaml"
  echo saved-token >"$dir/token"
  mkdir -p "$dir/secrets"
  echo saved-key >"$dir/secrets/entra.pem"
  for line in 'ENTRA_CLIENT_SECRET=' 'ENTRA_CLIENT_SECRET= # fill this in' \
    'ENTRA_CLIENT_SECRET="" # placeholder'; do
    echo "$line" >"$dir/scanner.env"
    start "$secret" --
    [ "$status" -eq 0 ]
    [ "$(command cat "$dir/scanner.env")" = "ENTRA_CLIENT_SECRET=\"$secret\"" ]
  done
}

@test "does not ask again for a saved secret that holds = or #" {
  local line
  saved_scanner
  for line in 'ENTRA_CLIENT_SECRET=bWFkZS11cA==' 'ENTRA_CLIENT_SECRET="abc= #xyz"'; do
    echo "$line" >"$dir/scanner.env"
    start --
    [ "$status" -eq 0 ]
    [ "$(command cat "$dir/scanner.env")" = "$line" ]
  done
}

@test "refuses a setting whose value is on the next line" {
  printf 'sources:\n  a:\n    credential:\n      secret_env:\n        LATER\n' >given.yaml
  start "$secret" -- given.yaml
  [ "$status" -eq 1 ]
  [[ "$output" == *"secret_env in ilune.yaml has no value on its line"* ]]
  [ ! -e "$dir/token" ]
}

@test "--replace changes only the named secret" {
  saved_scanner
  start new-secret -- --replace ENTRA_CLIENT_SECRET
  [ "$status" -eq 0 ]
  [ "$(cat "$dir/scanner.env")" = 'KEPT=1
ENTRA_CLIENT_SECRET="new-secret"' ]
  [ "$(cat "$dir/token")" = old-token ]
}

@test "--replace refuses a name that ilune.yaml does not use, and lists those it does" {
  saved_scanner
  for name in OTHER_SECRET 'ENTRA.*' ILUNE_TOKEN; do
    start x -- --replace "$name"
    [ "$status" -eq 1 ]
    [[ "$output" == *"It uses: ENTRA_CLIENT_SECRET"* ]]
  done
  grep -q '^ENTRA_CLIENT_SECRET="old"$' "$dir/scanner.env"
}

@test "refuses an empty value" {
  saved_scanner
  start "" -- --replace ENTRA_CLIENT_SECRET
  [ "$status" -eq 1 ]
  [[ "$output" == *"ENTRA_CLIENT_SECRET cannot be empty"* ]]
  grep -q '^ENTRA_CLIENT_SECRET="old"$' "$dir/scanner.env"
}

@test "does not show a secret written where a variable's name belongs" {
  printf 'sources:\n  a:\n    credential: {secret_env: "%s"}\n' "$secret" >given.yaml
  start -- given.yaml
  [ "$status" -eq 1 ]
  [[ "$output" == *"is not a variable's name"* ]]
  [[ "$output" != *"$secret"* ]]
  [ ! -e "$dir/ilune.yaml" ]
}

@test "refuses a file that the container cannot read" {
  for path in /path/to/ilune.pem /etc/ilune/secrets/../token /etc/ilune/secrets/; do
    printf 'sources:\n  a:\n    credential:\n      certificate_file: "%s"\n' "$path" >given.yaml
    start -- given.yaml
    [ "$status" -eq 1 ]
    [[ "$output" == *"certificate_file is $path, which the container cannot read"* ]]
  done
}

@test "does not ask for a token that a CI platform issues" {
  printf 'sources:\n  a:\n    credential: {token_env: CI_JWT}\n' >given.yaml
  start token -- given.yaml
  [ "$status" -eq 0 ]
  [[ "$output" == *"This script does not ask for it."* ]]
  [ ! -e "$dir/scanner.env" ]
}

@test "adds the user to deploy/.env when it is not 1000, once" {
  saved_scanner
  printf 'POSTGRES_PASSWORD=ci' >"$repo/deploy/.env"
  FAKE_UID=1001 FAKE_GID=121 start --
  [ "$status" -eq 0 ]
  [[ "$output" == *"Added ILUNE_SCANNER_USER=1001:121 to deploy/.env"* ]]
  FAKE_UID=1001 FAKE_GID=121 start --
  [ "$(cat "$repo/deploy/.env")" = 'POSTGRES_PASSWORD=ci
ILUNE_SCANNER_USER=1001:121' ]
}

@test "stops as root" {
  saved_scanner
  FAKE_UID=0 start --
  [ "$status" -eq 1 ]
  [[ "$output" == *"must not run as root"* ]]
}

@test "stops when Ilune is not installed" {
  rm "$repo/deploy/.env"
  block_config given.yaml
  start -- given.yaml
  [ "$status" -eq 1 ]
  [[ "$output" == *"docs/get-started/install.md"* ]]
  [ ! -e "$dir/ilune.yaml" ]
}

@test "stops before asking when Docker cannot be reached" {
  saved_scanner
  FAIL=info start --
  [ "$status" -eq 1 ]
  [[ "$output" == *"cannot reach Docker"* ]]
}

@test "does not start the scanner when the check of ilune.yaml fails" {
  saved_scanner
  FAIL=validate start --
  [ "$status" -eq 1 ]
  [[ "$output" == *"ilune.yaml is not valid: 1 error."* ]]
  [[ "$output" == *"the scanner was not started"* ]]
  run ! grep -q ' up ' docker.log
}

@test "reports a scanner that does not start" {
  saved_scanner
  FAIL=up start --
  [ "$status" -eq 1 ]
  [[ "$output" != *"The scanner started."* ]]
}

@test "leaves the old ilune.yaml when the answers run out" {
  saved_scanner
  cp "$dir/ilune.yaml" before.yaml
  flow_config given.yaml
  echo y >answers
  run "$dir/start.sh" given.yaml <answers
  [ "$status" -eq 1 ]
  [[ "$output" == *"there is no answer to read"* ]]
  cmp before.yaml "$dir/ilune.yaml"
}

@test "an interrupted write leaves the old file whole and no temporary file" {
  saved_scanner
  cp "$dir/scanner.env" before.env
  FAIL=interrupt start new-secret -- --replace ENTRA_CLIENT_SECRET
  [ "$status" -ne 0 ]
  cmp before.env "$dir/scanner.env"
  [ -z "$(find "$dir" -name '*.??????' ! -name '*.yaml')" ]
  run ! grep -q ' up ' docker.log
}

@test "--help explains the commands, and other options are a usage error" {
  start -- --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"--replace NAME"* ]]
  for arguments in --force --replace "a b"; do
    # shellcheck disable=SC2086
    start -- $arguments
    [ "$status" -eq 2 ]
  done
}
