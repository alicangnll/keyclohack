#!/usr/bin/env bash
# End-to-end keyclohack demo against a throwaway local Keycloak.
#
#   ./scripts/demo.sh
#
# Starts docker-compose.demo.yml (Keycloak 26.3.1), creates an intentionally
# vulnerable realm, runs a scan with brute force, and writes reports to
# reports/demo/. Only ever run this against the local container.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

KEYCLOAK_URL="${KEYCLOAK_URL:-http://127.0.0.1:8090}"
REPORT_DIR="${REPORT_DIR:-reports/demo}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for the demo" >&2
  exit 1
fi

echo "[*] starting demo Keycloak at $KEYCLOAK_URL"
docker compose -f docker-compose.demo.yml up -d >/dev/null

echo "[*] waiting for Keycloak to become ready"
ready=0
for _ in $(seq 1 60); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$KEYCLOAK_URL/realms/master/.well-known/openid-configuration" || true)" = "200" ]; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" != "1" ]; then
  echo "Keycloak did not become ready" >&2
  exit 1
fi

echo "[*] bootstrapping the intentionally-vulnerable demo realm"
TOKEN=$(curl -s -X POST "$KEYCLOAK_URL/realms/master/protocol/openid-connect/token" \
  -d 'grant_type=password&client_id=admin-cli&username=admin&password=admin&scope=openid' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin).get("access_token",""))')
if [ -z "$TOKEN" ]; then
  echo "could not obtain an admin token" >&2
  exit 1
fi

# Make password recovery active on master so the CVE-2026-18963 safe check is
# demonstrable (partial realm update; other settings are left untouched).
curl -s -o /dev/null -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "$KEYCLOAK_URL/admin/realms/master" \
  -d '{"resetPasswordAllowed":true}' || true

curl -s -o /dev/null -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "$KEYCLOAK_URL/admin/realms" \
  -d '{"realm":"demo","enabled":true,"registrationAllowed":true,"resetPasswordAllowed":true,"rememberMe":true,"loginWithEmailAllowed":true,"duplicateEmailsAllowed":false,"sslRequired":"external","accessTokenLifespan":300}' || true

for user_json in \
  '{"username":"alice","email":"alice@example.com","emailVerified":true,"enabled":true,"firstName":"Alice","lastName":"Demo","credentials":[{"type":"password","value":"Password1!","temporary":false}]}' \
  '{"username":"bob","email":"bob@example.com","emailVerified":true,"enabled":true,"firstName":"Bob","lastName":"Demo","credentials":[{"type":"password","value":"Summer2026!","temporary":false}]}'; do
  curl -s -o /dev/null -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    "$KEYCLOAK_URL/admin/realms/demo/users" -d "$user_json" || true
done

echo "[*] building keyclohack"
go build -o bin/keyclohack .

echo "[*] scanning $KEYCLOAK_URL (brute force enabled with the embedded wordlists)"
./bin/keyclohack scan \
  -u "$KEYCLOAK_URL" \
  --brute \
  --show-evidence \
  --format console,json,markdown,html,sarif \
  --output "$REPORT_DIR"

echo
echo "[+] demo done. Reports:"
find "$REPORT_DIR" -maxdepth 1 -type f | sort
