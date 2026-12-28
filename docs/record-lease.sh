#!/usr/bin/env bash
# Use the disposable Compose stack from this repo, with the venv active.
set -eu
project=${COMPOSE_PROJECT_NAME:-sable}
addr=$(docker compose -p "$project" port pg 5432)
export DEMO_PG=$(docker compose -p "$project" ps -q pg)
export XDG_RUNTIME_DIR=$(mktemp -d /tmp/sable-demo.XXXXXX)
export PATH="$PWD/target/release:$PATH"
sabled start --foreground &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
(
    cd "$XDG_RUNTIME_DIR"
    printf 'demo\n' | sable init
    printf 'demo\npostgresql://postgres:test-postgres-only@%s/app_db?sslmode=disable\n' "$addr" | sable set SABLE_PG_ADMIN_URL
    printf 'demo\nsable_app_owner\n' | sable set SABLE_PG_ROLE_app_rw
    printf 'demo\n' | sable unseal
    cat >psql-demo <<'PY'
#!/usr/bin/env python3
import os, subprocess, urllib.parse
url = urllib.parse.urlsplit(os.environ.pop("DATABASE_URL"))
# Feed the password over stdin, keeping it out of argv and Docker metadata.
cmd = ['docker','exec','-i',os.environ['DEMO_PG'],'sh','-c',
       'read -r PGPASSWORD && export PGPASSWORD && exec psql -e -X -h 127.0.0.1 -U "$1" -d app_db -At -c "SELECT session_user" -c "SELECT pg_sleep(30)"',
       'psql',url.username]
raise SystemExit(subprocess.run(cmd, stderr=subprocess.STDOUT, input=(url.password+'\n').encode(),check=False).returncode)
PY
    chmod 700 psql-demo
)
vhs docs/lease.tape
