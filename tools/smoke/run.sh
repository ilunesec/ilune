#!/usr/bin/env bash
# The end-to-end smoke test: builds ilune and the ilune-server image, starts the Compose stack
# with a Vault development server beside it, signs in the supported way, runs ilune scan
# --upload against the Vault, and checks the run, its coverage and its records through the API.
# The stack runs on ports and addresses other than the defaults, set in its env file as
# deploy/.env sets them, so the test also checks that Dex and the control plane follow them.
# On a failure it prints every service's log. It always removes the stack, its volumes and the
# images it built.
#
# Usage: tools/smoke/run.sh [--browser], from anywhere in the repository. It needs Docker with
# Compose and buildx, Go, curl, jq, openssl and timeout. It runs as its own Compose project
# (SMOKE_PROJECT, ilune-smoke by default) on its own ports, so a development stack keeps running
# beside it.
#
# With --browser, it then runs the browser test in web/browser. That also needs Node, Corepack,
# unzip, the packages of web/ and Playwright's Chromium (docs/contribute/development.md). After a
# failure, the screenshots and traces are under web/browser/results.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
project=${SMOKE_PROJECT:-ilune-smoke}
export SMOKE_SERVER_PORT=${SMOKE_SERVER_PORT:-18080}
export SMOKE_DEX_PORT=${SMOKE_DEX_PORT:-25556}
export SMOKE_VAULT_PORT=${SMOKE_VAULT_PORT:-18200}
# 127.0.0.1 rather than the default localhost, so a value left at its default fails the checks.
web_url="http://127.0.0.1:$SMOKE_SERVER_PORT"
dex_url="http://127.0.0.1:$SMOKE_DEX_PORT"
api="$web_url/api/v1"
vault_address="https://127.0.0.1:$SMOKE_VAULT_PORT"
# A value seeded into Vault that the scan must never contain, because Ilune reads secret metadata
# only.
marker=SECRET-VALUE-MUST-NEVER-APPEAR
work=""
passed=false
browser=false

# Compose prefers the shell's variables to the env file's, so the shell's copies of the variables
# the env file sets are removed. So are two that would change the stack the test needs: a required
# one-time code turns off the password grant, and a profile adds services. A command run with
# compose_deadline set is stopped after that many seconds. compose names the project with -p, so
# that a clean-up never reaches another stack. compose_unnamed leaves the name to the env file.
compose_unnamed() {
  local name unset=(-u ILUNE_REQUIRE_TOTP -u COMPOSE_PROFILES) deadline=()
  while IFS='=' read -r name _; do
    unset+=(-u "$name")
  done <"$work/env"
  [[ -z "${compose_deadline:-}" ]] || deadline=(timeout "$compose_deadline")
  ${deadline[@]+"${deadline[@]}"} env "${unset[@]}" docker compose --env-file "$work/env" \
    -f "$root/deploy/compose.yaml" -f "$root/deploy/compose.build.yaml" \
    -f "$root/tools/smoke/compose.yaml" "$@"
}

compose() {
  compose_unnamed -p "$project" "$@"
}

fail() {
  echo "smoke: $*" >&2
  exit 1
}

step() {
  echo "== $*"
}

finish() {
  local status=$?
  if [[ -n "$work" && -f "$work/env" ]]; then
    if [[ "$passed" != true ]]; then
      echo "smoke: failed; the log of every service follows" >&2
      compose logs --no-color --timestamps >&2 || true
    fi
    compose down --volumes --remove-orphans --rmi local >/dev/null 2>&1 ||
      echo "smoke: could not remove the Compose project $project" >&2
    docker image rm "$project-server" >/dev/null 2>&1 || true # --rmi local keeps a named image
  fi
  [[ -n "$work" ]] && rm -r -- "$work"
  exit "$status"
}

need() {
  local tool
  for tool in docker go curl jq openssl git timeout; do
    command -v "$tool" >/dev/null || fail "$tool is needed and is not on PATH"
  done
  docker compose version >/dev/null 2>&1 || fail "docker compose is needed"
  docker buildx version >/dev/null 2>&1 ||
    fail "docker buildx is needed: the Dockerfile's cache mounts need BuildKit"
  [[ "$browser" != true ]] || need_browser
}

# need_browser checks for the browser test's tools before the stack, which takes minutes to start.
need_browser() {
  local tool
  for tool in node corepack unzip; do
    command -v "$tool" >/dev/null || fail "$tool is needed and is not on PATH"
  done
  (cd "$root/web" && corepack pnpm exec playwright --version) >/dev/null 2>&1 ||
    fail "Playwright is not installed: run corepack pnpm install in web/"
}

# write_env makes the Compose settings for this run only: generated passwords, and the smaller
# memory settings a CI runner has room for. Nothing here is a real secret.
write_env() {
  (
    umask 077
    for name in POSTGRES_PASSWORD ILUNE_DB_PASSWORD DEX_DB_PASSWORD SMOKE_VAULT_ROOT_TOKEN; do
      echo "$name=$(openssl rand -hex 24)"
    done
    echo "POSTGRES_MEMORY=1g"
    echo "POSTGRES_SHARED_BUFFERS=128MB"
    echo "POSTGRES_SHM_SIZE=128m"
    # The test scans Vault, whose connector is experimental.
    echo "GO_TAGS=experimental"
    echo "COMPOSE_PROJECT_NAME=$project"
    echo "ILUNE_WEB_PORT=$SMOKE_SERVER_PORT"
    echo "ILUNE_DEX_PORT=$SMOKE_DEX_PORT"
    echo "ILUNE_WEB_URL=$web_url"
    echo "ILUNE_DEX_URL=$dex_url"
    # sign_in uses the password grant, which is off by default.
    echo "ILUNE_ALLOW_PASSWORD_GRANT=true"
  ) >"$work/env"
}

# check_project checks that the env file alone names the Compose project, as COMPOSE_PROJECT_NAME
# in deploy/.env does for the documented commands, which name no project.
check_project() {
  local name
  name=$(compose_unnamed config --format json | jq -r .name)
  [[ "$name" == "$project" ]] || fail "the env file names the project $name, not $project"
}

start_stack() {
  check_project
  step "build ilune"
  (cd "$root" && CGO_ENABLED=0 go build -trimpath -tags experimental -o "$work/ilune" ./cmd/ilune)
  step "build the ilune-server image"
  compose build ilune-server dex-certs
  step "start the stack"
  # A run cut short before its own clean-up, such as by a reboot, can leave a stack that holds
  # the ports.
  compose down --volumes --remove-orphans
  compose up -d --no-build --wait --wait-timeout 300
}

# vault_cli runs the vault command in the Vault container, as its root token.
vault_cli() {
  compose exec -T -e VAULT_TOKEN="$vault_root" vault vault "$@"
}

# seed_vault gives the scan something to find: an AppRole role with a secret ID, and a KV
# version 2 secret holding the marker. The scanner's token gets only the read-only policy the
# Vault setup page gives.
seed_vault() {
  step "seed Vault"
  vault_cli auth enable approle >/dev/null
  vault_cli write auth/approle/role/smoke-app token_policies=default >/dev/null
  vault_cli write -f auth/approle/role/smoke-app/secret-id >/dev/null
  vault_cli kv put -mount=secret smoke/database password="$marker" >/dev/null
  local fence='```'
  sed -n "/^${fence}hcl\$/,/^${fence}\$/{/^${fence}/d;p;}" "$root/connectors/vault/SETUP.md" \
    >"$work/ilune-reader.hcl"
  [[ -s "$work/ilune-reader.hcl" ]] || fail "no policy found in connectors/vault/SETUP.md"
  compose exec -T -e VAULT_TOKEN="$vault_root" vault \
    vault policy write ilune-reader - <"$work/ilune-reader.hcl" >/dev/null
  vault_token=$(vault_cli token create -policy=ilune-reader -no-default-policy -ttl=1h \
    -field=token)
  compose exec -T vault cat /vault/file/vault-ca.pem >"$work/vault-ca.pem"
}

# check_bad_addresses checks that Dex refuses to start, and names the setting, for two addresses:
#   - one with a path, which would move Dex's issuer away from the /dex path where the control
#     plane reaches it
#   - an IPv4 address that browsers write differently in the origin they send
check_bad_addresses() {
  step "check that Dex refuses bad addresses"
  check_bad_address ILUNE_DEX_URL "$dex_url/"
  check_bad_address ILUNE_WEB_URL "http://127.1:$SMOKE_SERVER_PORT"
}

# check_bad_address checks that Dex refuses to start with name set to value, and names it.
check_bad_address() {
  local name=$1 value=$2 output status=0
  output=$(compose_deadline=60 compose run --rm --no-deps -T -e "$name=$value" dex 2>&1) ||
    status=$?
  # timeout exits 124 when Dex was still running at the deadline.
  [[ $status != 0 && $status != 124 ]] || fail "Dex started with $name=$value: $output"
  grep -qF "$name is" <<<"$output" || fail "Dex's error does not name $name: $output"
}

# check_addresses checks that Dex and the control plane use the addresses in the env file: Dex's
# issuer, the origin it allows and the web UI's redirect addresses, and the issuer the control
# plane gives the web UI.
check_addresses() {
  step "check the addresses"
  local discovery headers issuer=$dex_url/dex rendered path
  headers=$work/headers
  discovery=$(curl -sSf -D "$headers" -H "Origin: $web_url" \
    "$issuer/.well-known/openid-configuration")
  jq -e --arg issuer "$issuer" '.issuer == $issuer' <<<"$discovery" >/dev/null ||
    fail "Dex's issuer is not $issuer: $discovery"
  grep -qixF "access-control-allow-origin: $web_url"$'\r' "$headers" ||
    fail "Dex does not allow the origin $web_url: $(cat "$headers")"
  # Dex accepts any loopback redirect address from a public client, so asking Dex would prove
  # nothing about the web UI's own. Read the configuration file that its image renders instead.
  rendered=$(compose exec -T dex sh -c 'cat /tmp/*')
  for path in auth/callback signed-out; do
    grep -qxF -- "      - $web_url/$path" <<<"$rendered" ||
      fail "Dex's configuration does not list $web_url/$path: $rendered"
  done
  # Only compose.dev.yaml, which this stack does not use, may allow the development server.
  if grep -F "127.0.0.1:5173" <<<"$rendered"; then
    fail "Dex allows the web UI's development server"
  fi
  curl -sSf "$web_url/config.json" | jq -e --arg issuer "$issuer" '.oidc.issuer == $issuer' \
    >/dev/null || fail "the control plane does not give the web UI the issuer $issuer"
}

# check_password_grant renders Dex's configuration for each pair of settings. Only
# ILUNE_ALLOW_PASSWORD_GRANT=true without a required one-time code may offer the password grant, so
# an empty value may not. A value other than true or false stops Dex, so that a typo is not taken as
# either. No pair may allow the refresh_token grant, which would keep a sign-in going past the ID
# token's lifetime.
check_password_grant() {
  step "check when Dex offers the password grant"
  local allow totp rendered offered
  for allow in '' false true; do
    for totp in false true; do
      rendered=$(compose run --rm --no-deps -T -e "ILUNE_ALLOW_PASSWORD_GRANT=$allow" \
        -e "ILUNE_REQUIRE_TOTP=$totp" dex gomplate -f /etc/dex/config.yaml)
      # Without a grantTypes line, Dex allows refresh_token by default.
      grep -qE '^  grantTypes:' <<<"$rendered" || fail "no grantTypes line: $rendered"
      if grep -qE '^  grantTypes:.*refresh_token' <<<"$rendered"; then
        fail "refresh tokens with ALLOW=$allow, REQUIRE_TOTP=$totp: $rendered"
      fi
      offered=$(grep -cE '^  (passwordConnector:|grantTypes:.*password)' <<<"$rendered") || true
      if [[ $allow == true && $totp == false ]]; then
        [[ $offered == 2 ]] || fail "no password grant with the setting on: $rendered"
      else
        [[ $offered == 0 ]] ||
          fail "password grant with ALLOW=$allow, REQUIRE_TOTP=$totp: $rendered"
      fi
    done
  done
  check_bad_address ILUNE_ALLOW_PASSWORD_GRANT yes
}

# sign_in creates a local account, makes it the administrator with a bootstrap token, and
# signs it in with Dex's password grant, as the install guide does. The ID token must last the 8
# hours of expiry.idTokens: without that setting, Dex issues it for 24.
sign_in() {
  local bootstrap
  step "create the administrator"
  admin_password=$(compose exec -T ilune-server /ilune-server create-account \
    --email "$admin_email" --username smoke)
  bootstrap=$(compose exec -T ilune-server /ilune-server bootstrap-token)
  token=$(printf '%s' "$admin_password" | curl -sSf "$dex_url/dex/token" \
    -d grant_type=password -d client_id=ilune-web -d 'scope=openid email profile' \
    --data-urlencode "username=$admin_email" --data-urlencode password@- | jq -er .id_token)
  local lifetime
  lifetime=$(jq -rR 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson
    | .exp - .iat' <<<"$token")
  [[ "$lifetime" == 28800 ]] || fail "the ID token lasts $lifetime seconds, not 8 hours"
  jq -n --arg token "$bootstrap" '{token: $token}' |
    call POST /bootstrap/claim --data @- >/dev/null
}

# call sends an API request as the administrator and prints the answer. A refused request
# fails the test with the problem the control plane gave.
call() {
  local method=$1 path=$2 answer
  shift 2
  answer=$(curl -sS -X "$method" "$api$path" -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' -w '\n%{http_code}' "$@")
  local code=${answer##*$'\n'}
  answer=${answer%$'\n'*}
  [[ "$code" == 2* ]] || fail "$method $path answered $code: $answer"
  printf '%s\n' "$answer"
}

# configure_scanner creates the source and a scanner for it, and writes the scanner's
# ilune.yaml from the entry the control plane offers for the source.
configure_scanner() {
  step "create the source and the scanner"
  source_id=$(jq -n --arg address "$vault_address" \
    '{name: "smoke-vault", integration: "vault", config: {address: $address}}' |
    call POST /sources --data @- | jq -er .id)
  scanner_token=$(jq -n --arg id "$source_id" \
    '{name: "smoke", environment: "testing", sources: [$id]}' |
    call POST /scanners --data @- | jq -er .token.token)
  local entry
  entry=$(call GET "/sources/$source_id/scanner-entry?credential_type=vault_token" |
    jq -er .entry)
  secret_env=$(sed -n 's/^ *secret_env: *"\{0,1\}\([A-Z0-9_]*\)"\{0,1\}$/\1/p' <<<"$entry")
  [[ -n "$secret_env" ]] || fail "the scanner entry names no secret_env: $entry"
  {
    printf 'server:\n  url: "%s"\n' "$web_url"
    # ilune expands the variable itself. A token written into the file is refused.
    # shellcheck disable=SC2016
    printf '  token: "${ILUNE_TOKEN}"\nsources:\n'
    printf '  %s\n' "${entry//$'\n'/$'\n'  }"
    printf '    ca_file: "%s"\n' "$work/vault-ca.pem"
  } >"$work/ilune.yaml"
}

scan() {
  step "scan and upload"
  mkdir "$work/scans"
  env ILUNE_TOKEN="$scanner_token" "$secret_env=$vault_token" "$work/ilune" scan \
    --source smoke-vault --config "$work/ilune.yaml" --output-dir "$work/scans" --upload ||
    fail "ilune scan --upload exited $?"
  [[ -s "$work/scans/smoke-vault.ndjson" ]] || fail "ilune scan wrote no scan file"
  # grep exits 1 for no match. Any other failure must not pass as one.
  local found=0
  grep -q -- "$marker" "$work/scans/smoke-vault.ndjson" || found=$?
  case $found in
  0) fail "the scan file holds a secret value" ;;
  1) ;;
  *) fail "could not search the scan file for the secret value" ;;
  esac
}

# check_run checks that the control plane stored one complete run with every unit
# complete, and that the inventory holds what the seed made.
check_run() {
  step "check the run and its records"
  local runs run
  runs=$(call GET "/runs?source_id=$source_id")
  [[ $(jq '.runs | length' <<<"$runs") == 1 ]] || fail "expected one run: $runs"
  run=$(call GET "/runs/$(jq -r '.runs[0].id' <<<"$runs")")
  jq -e '.state == "complete" and .trigger == "upload"' <<<"$run" >/dev/null ||
    fail "the run is not a complete upload: $run"
  jq -e '[.coverage[].unit] | sort ==
    ["approle_roles/cluster", "jwt_roles/cluster", "kubernetes_roles/cluster",
     "kv_secrets/cluster"]' <<<"$run" >/dev/null || fail "unexpected coverage units: $run"
  jq -e 'all(.coverage[]; .status == "complete")' <<<"$run" >/dev/null ||
    fail "a unit is not complete: $run"
  check_record vault.approle_role smoke-app
  check_record vault.kv_secret smoke/database
}

# check_record checks that the source has one present record with the given kind and name.
check_record() {
  local kind=$1 name=$2 records
  records=$(call GET "/records?source_id=$source_id&kind=$kind&presence=present")
  jq -e --arg name "$name" '[.records[] | select(.content.display_name == $name)] | length == 1' \
    <<<"$records" >/dev/null || fail "no $kind record named $name: $records"
}

# check_browser runs the browser test: the Administrator and a new Viewer sign in on Dex's page and
# open the web UI's pages.
check_browser() {
  step "check the web UI in a browser"
  local viewer_email=smoke-viewer@example.test viewer_password
  viewer_password=$(jq -n --arg email "$viewer_email" \
    '{email: $email, username: "smoke viewer", role: "viewer"}' |
    call POST /users --data @- | jq -er .password)
  # The settings are exported, so that no password is on a command line. DEBUG would make
  # Playwright print what it types. The sed removes an ID token that an error quotes in an address.
  if (
    unset DEBUG
    export ILUNE_BROWSER_URL=$web_url ILUNE_BROWSER_RESULTS=$work/results
    export ILUNE_BROWSER_ADMIN_EMAIL=$admin_email ILUNE_BROWSER_ADMIN_PASSWORD=$admin_password
    export ILUNE_BROWSER_VIEWER_EMAIL=$viewer_email
    export ILUNE_BROWSER_VIEWER_PASSWORD=$viewer_password
    cd "$root/web"
    corepack pnpm exec playwright test -c browser/playwright.config.ts \
      --output "$work/playwright" 2>&1 | sed -E 's/eyJ[A-Za-z0-9_.-]+/[token]/g'
  ); then
    return
  fi
  keep_results "$admin_password" "$viewer_password"
  fail "the browser test failed"
}

# keep_results moves what the failed browser test left to a folder of its own under
# web/browser/results. It first searches it, also inside the traces, for the passwords given and
# for ID tokens, and keeps nothing if it finds one.
keep_results() {
  local zip number=0 passwords=0 tokens=0 destination
  [[ -d "$work/results" ]] || return 0
  mkdir "$work/unpacked"
  while IFS= read -r -d '' zip; do
    unzip -q "$zip" -d "$work/unpacked/$((number += 1))" || fail "could not unpack $zip"
  done < <(find "$work/results" -name '*.zip' -print0)
  # grep exits 1 for no match. Any other status keeps nothing.
  grep -rqF -f <(printf '%s\n' "$@") "$work/results" "$work/unpacked" || passwords=$?
  grep -rqE 'eyJ[A-Za-z0-9_-]{8,}\.eyJ' "$work/results" "$work/unpacked" || tokens=$?
  [[ $passwords == 1 && $tokens == 1 ]] ||
    fail "the browser test's files may hold a password or a token, so none are kept"
  destination=$root/web/browser/results/$(date +%Y%m%d-%H%M%S)
  mkdir -p "${destination%/*}"
  mv "$work/results" "$destination"
  echo "smoke: the browser test's screenshots and traces are in $destination" >&2
}

main() {
  case "$*" in
  '') ;;
  --browser) browser=true ;;
  *) fail "usage: tools/smoke/run.sh [--browser]" ;;
  esac
  need
  trap finish EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  work=$(mktemp -d)
  write_env
  admin_email=smoke@example.test
  vault_root=$(sed -n 's/^SMOKE_VAULT_ROOT_TOKEN=//p' "$work/env")
  start_stack
  seed_vault
  check_addresses
  check_bad_addresses
  check_password_grant
  sign_in
  configure_scanner
  scan
  check_run
  [[ "$browser" != true ]] || check_browser
  passed=true
  echo "smoke: passed"
}

main "$@"
