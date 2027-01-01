# Load test

Ilune targets up to 100,000 non-human identities and 1,000,000 related records per source with
95th-percentile UI list latencies under 1 second. The standalone Go module in `tools/loadtest`
verifies ingestion throughput, reconciliation, and query performance at that scale.

`loadtest run` generates a deterministic, seed-driven Microsoft Entra ID stream (identities, app
permissions, directory roles, delegated grants, owners, credentials, and sign-in usage), uploads it
through `/api/v1`, uploads a second mutated stream (dropping 4% of records per area, modifying 5%,
and adding 1% so reconciliation runs underneath the deletion threshold), and benchmarks up to 40
sequential calls across each web UI list endpoint.

## 1. Start an isolated control plane

Always run `loadtest` against a dedicated, throwaway Compose project (`-p ilune-load`) outside your
repository directory, because two synthetic runs consume roughly 4.5 GB of PostgreSQL disk space:

1. Create a working directory, generate database passwords, and write a port-override file:

    ```sh
    mkdir -p ~/ilune-load && cd ~/ilune-load
    (umask 077; set -C
      { for v in POSTGRES_PASSWORD ILUNE_DB_PASSWORD DEX_DB_PASSWORD; do
          echo "$v=$(openssl rand -hex 24)"; done
        # Step 3 signs in with the password grant, which is off by default.
        echo ILUNE_ALLOW_PASSWORD_GRANT=true; } > load.env)
    cat > compose.load.yaml <<'EOF'
    services:
      dex:
        ports: !override ["127.0.0.1:25556:15556"]
      ilune-server:
        ports: !override ["127.0.0.1:18080:8080"]
    EOF
    ```

2. Confirm ports `25556` and `18080` are free (`ss -ltn`), then start the isolated stack
   from the Ilune repository root:

    ```sh
    load=(docker compose -p ilune-load --env-file ~/ilune-load/load.env
      -f deploy/compose.yaml -f deploy/compose.build.yaml
      -f ~/ilune-load/compose.load.yaml)
    "${load[@]}" up -d --build --wait
    ```

3. Bootstrap an Administrator account and write a 7-day API token to `~/ilune-load/token`:

    ```sh
    password=$("${load[@]}" exec -T ilune-server /ilune-server create-account \
      --email load@example.test --username load | tail -1)
    bootstrap=$("${load[@]}" exec -T ilune-server /ilune-server bootstrap-token | tail -1)
    id_token=$(printf '%s' "$password" | curl -s http://127.0.0.1:25556/dex/token \
      -d grant_type=password -d client_id=ilune-web -d 'scope=openid email profile' \
      --data-urlencode username=load@example.test --data-urlencode password@- | jq -er .id_token)
    curl -sf -X POST http://127.0.0.1:18080/api/v1/bootstrap/claim \
      -H "Authorization: Bearer $id_token" -H 'Content-Type: application/json' \
      -d "{\"token\": \"$bootstrap\"}"
    (umask 077; curl -sf -X POST http://127.0.0.1:18080/api/v1/tokens \
      -H "Authorization: Bearer $id_token" -H 'Content-Type: application/json' \
      -d '{"name": "load test", "expires_in_days": 7}' | jq -er .token > ~/ilune-load/token)
    ```

## 2. Build and run the benchmark

Build `tools/loadtest` from its own module directory and run the benchmark:

```sh
(cd tools/loadtest && go build -o ~/ilune-load/loadtest .)
ILUNE_TOKEN_FILE=~/ilune-load/token ~/ilune-load/loadtest run | tee ~/ilune-load/result.md
```

`loadtest run` creates the `loadtest-entra` source, disables its automatic schedule, streams both
550 MB scans from temporary files, and outputs a Markdown table reporting ingest durations, change
counts, and p50, p95, and maximum query latencies (after 2 untimed warm-up calls per endpoint). On
a 4-core laptop with Compose's default 1-CPU container caps, each 1.1M-record upload takes 8 to 15
minutes, and the whole run about 50 minutes. Ilune stops an upload after 30 minutes. At this size,
use the PostgreSQL memory settings for more than 20,000 identities from
[Configure](../operate/configure.md), by adding them to `load.env`.

| Flag | Default | Description |
| --- | --- | --- |
| `-identities` | `100000` | Number of synthetic identities in the first scan |
| `-records` | `1000000` | Number of related credentials, grants, owners, and usage records in the first scan |
| `-seed` | `1` | Deterministic PRNG seed (each seed generates a distinct tenant UUID so multiple seeds can coexist as separate sources) |
| `-source` | `loadtest-entra` | Source name to create (`run` aborts if the source already exists) |
| `-calls` | `40` | Maximum timed requests per list query |
| `-warmup` | `2` | Untimed warm-up requests before timing each query |
| `-budget` | `1m` | Per-query time budget (stops timing a slow query once elapsed after at least 5 calls) |
| `-server` | `http://127.0.0.1:18080` | Target control plane URL |
| `-dir` | System temporary directory | Scratch directory for generated ~550 MB `.ndjson` files (cleaned up on exit) |

To re-benchmark list queries after tuning `ilune-server` or PostgreSQL without re-uploading both
scans, register a scanner for `loadtest-entra` with `$id_token` (if timing scan-request routes as
well) and run `loadtest measure`:

```sh
curl -sf -X POST http://127.0.0.1:18080/api/v1/scanners \
  -H "Authorization: Bearer $id_token" -H 'Content-Type: application/json' \
  -d '{"name": "load test", "environment": "testing", "sources": ["loadtest-entra"]}' \
  > /dev/null
ILUNE_TOKEN_FILE=~/ilune-load/token ~/ilune-load/loadtest measure
```

To inspect a synthetic stream on disk without uploading, run
`~/ilune-load/loadtest generate -scan 1 -out scan.ndjson`.

## 3. Tear down the throwaway stack

Remove the `ilune-load` containers and volumes (always verify `-p ilune-load` is included in
`${load[@]}` so you never delete volumes belonging to another deployment):

```sh
"${load[@]}" down -v
```
