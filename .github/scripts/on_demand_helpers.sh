# Sourced by the setup matrix's on-demand scenarios (bash, from the repository root). Each reads the running
# deployment itself: its database, its host command, its HTTP answers. Expects BASE, ADMIN_USER, ADMIN_PASS, WEB_PORT,
# SFTP_PORT, ADMIN_PORT and GO_BACK_TO in the environment.

ADMIN_AT="https://localhost:${ADMIN_PORT}"
# The administration's address, reached on 127.0.0.1 exactly (the name stays localhost, which the certificate names).
PIN=(--resolve "localhost:${ADMIN_PORT}:127.0.0.1")

# The same setup re-run as every other scenario's.
matrix_setup() {
  python3 dockvault.py setup --non-interactive \
    --server-name localhost \
    --admin-username "$ADMIN_USER" --admin-email admin@dockvault-matrix.com \
    --admin-password "$ADMIN_PASS" \
    --cert-mode selfsigned --web-port "$WEB_PORT" --sftp-port "$SFTP_PORT" --enable-sftp "$@"
}

# The rows that stop a rollback, read from the table itself.
markers() {
  docker exec vault-db psql -U sftp_user -d sftp_db -tAc 'SELECT key FROM data_requirements ORDER BY key'
}

# The keys the host command names when asked what stops going back to GO_BACK_TO.
blockers() {
  docker exec vault python -m app.core.host_operator downgrade-blockers --target "$GO_BACK_TO" | python3 -c '
import json, sys
answer = [json.loads(line) for line in sys.stdin if line.startswith("{")][-1]
assert answer.get("ok"), answer
print("\n".join(sorted(b["key"] for b in answer["blockers"])))'
}

# What /info says serves the page: combined, user or admin. surface <base> [curl options]
surface() {
  curl -sS --cacert certs/cert.pem "${@:2}" "$1/info" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["surface"])'
}

# The HTTP status the administration's loopback port answers /health with; 000 when nothing answers.
admin_answers() {
  curl -sS -m 10 --cacert certs/cert.pem "${PIN[@]}" -o /dev/null -w '%{http_code}' "$ADMIN_AT/health" 2>/dev/null \
    || true
}

# The HTTP status /health answers with at <address>:<port>, under the name the certificate names; 000 when nothing
# answers there.
answers_at() {
  curl -sS -m 10 --cacert certs/cert.pem --resolve "localhost:$2:$1" -o /dev/null -w '%{http_code}' \
    "https://localhost:$2/health" 2>/dev/null || true
}

# What the web address's /health says of the administration on demand (off, running); - when it says nothing.
admin_word() {
  curl -sS --cacert certs/cert.pem "$BASE/health" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("admin_surface", "-"))'
}

# A bearer token for the first administrator, signed in at <base>.
sign_in() {
  curl -sS --cacert certs/cert.pem "${@:2}" -X POST "$1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

# This deployment's volumes (the prefix .env names), sorted, one a line.
deployment_volumes() {
  local prefix
  prefix="$(python3 -c 'import dockvault; print(dockvault.volume_prefix(dockvault.parse_env(open(".env").read())))')"
  docker volume ls --filter label=com.dockvault.managed=true --format '{{.Name}}' | grep "^${prefix}_" | sort
}
