#!/usr/bin/env bash
# NetShield AI - deploy the backend and the website to Vercel.
# Needs: Node.js, backend/.venv, a Vercel account and a PostgreSQL connection string.
# Run from anywhere:  bash deploy-vercel.sh
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
PY="$ROOT/backend/.venv/bin/python"
vc() { npx --yes vercel@latest "$@"; }
put() { printf '%s' "$2" | vc env add "$1" --environment production --force --yes >/dev/null; echo "  set $1"; }

[ -x "$PY" ] || { echo "backend/.venv is missing. Follow the README setup first."; exit 1; }
vc whoami >/dev/null 2>&1 || vc login

# The same project names are used again when the script is run again
mkdir -p "$ROOT/.vercel"
NAME_FILE="$ROOT/.vercel/netshield-name"
[ -s "$NAME_FILE" ] || echo "netshield-ai-$("$PY" -c 'import secrets; print(secrets.token_hex(2))')" > "$NAME_FILE"
WEB="$(cat "$NAME_FILE")"; API="$WEB-api"
WEB_URL="https://$WEB.vercel.app"; API_URL="https://$API.vercel.app"

read -r -s -p "Paste the Neon connection string (it stays hidden), then press Enter: " DB; echo
case "$DB" in postgresql://*|postgres://*) ;; *) echo "It must start with postgresql://"; exit 1;; esac
DB="postgresql://${DB#*://}"

echo "== 1/3 Administrator"
if (cd backend && DATABASE_URL="$DB" "$PY" -c '
from app.database import Base, engine
from app.create_admin import has_admin
Base.metadata.create_all(bind=engine)
raise SystemExit(0 if has_admin() else 3)'); then
  echo "  already exists"
else
  [ $? -eq 3 ] || { echo "Could not open the database. Check the connection string."; exit 1; }
  read -r -p "Administrator email: " EMAIL
  (cd backend && DATABASE_URL="$DB" "$PY" -m app.create_admin --username admin --email "$EMAIL")
fi

echo "== 2/3 Backend"
cd "$ROOT/backend"
vc project add "$API" >/dev/null 2>&1 || true
vc link --yes --project "$API"
put ENVIRONMENT production
put DATABASE_URL "$DB"
put SECRET_KEY "$("$PY" -c 'import secrets; print(secrets.token_urlsafe(48))')"
put CORS_ORIGINS "$WEB_URL"
vc deploy --prod --yes

echo "== 3/3 Website"
cd "$ROOT/frontend"
vc project add "$WEB" >/dev/null 2>&1 || true
vc link --yes --project "$WEB"
put NEXT_PUBLIC_API_URL "$API_URL"
vc deploy --prod --yes

echo "Checking the backend (the first start can take a minute)..."
if curl -fsS --retry 4 --retry-all-errors --max-time 90 "$API_URL/api/health"; then
  echo; echo "DONE. Your website: $WEB_URL  (username: admin)"
else
  echo; echo "Deployed, but the backend did not answer at $API_URL/api/health"
  echo "Open the project in the Vercel dashboard and read its Logs."; exit 1
fi
