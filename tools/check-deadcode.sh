#!/usr/bin/env bash
# Fails when Ilune's own packages have functions that no program reaches. deadcode only prints what
# it finds, so this turns any finding into a failure. The public library packages (record, sdk) are
# left out, because connectors outside this repository call them. Run it from the repository root.
# deadcode follows the host's GOOS, so it does not see files built only for another system, such as
# internal/dexadmin/lock_windows.go on Linux.
set -euo pipefail

# Without -test on purpose: a function only tests call is dead in the program. With the experimental
# tag, because without it no program registers the unfinished connectors.
found=$(go tool -modfile=tools/go.mod deadcode -tags=experimental \
  -filter '^github.com/ilunesec/ilune/(api|cmd|connectors|internal)(/|$)' ./...) || {
    echo "deadcode: the tool itself failed (see its error above); this is not a finding" >&2
    exit 1
  }
if [[ -n "$found" ]]; then
  printf '%s\n' "$found" >&2
  echo "deadcode: delete these, or call them from a program if they are meant to be used" >&2
  exit 1
fi
