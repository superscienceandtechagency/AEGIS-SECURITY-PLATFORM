#!/usr/bin/env sh
set -eu

ENV_FILE="${AEGIS_ENV_FILE:-/tmp/aegis-docker.env}"
E2E_FILE="${AEGIS_E2E_ENV_FILE:-/tmp/aegis-e2e.env}"
DEMO_EMAIL="${AEGIS_DEMO_EMAIL:-agency-demo@local.invalid}"

postgres_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
jwt_secret="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
demo_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

umask 077
cat >"$ENV_FILE" <<EOF
POSTGRES_DB=aegis
POSTGRES_USER=aegis
POSTGRES_PASSWORD=$postgres_password
JWT_SECRET=$jwt_secret
AEGIS_ADMIN_EMAIL=$DEMO_EMAIL
AEGIS_ADMIN_PASSWORD=$demo_password
EOF

cat >"$E2E_FILE" <<EOF
E2E_ADMIN_EMAIL=$DEMO_EMAIL
E2E_ADMIN_PASSWORD=$demo_password
EOF

printf 'Generated restricted env files:\n%s\n%s\n' "$ENV_FILE" "$E2E_FILE"
