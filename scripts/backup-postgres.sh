#!/usr/bin/env sh
set -eu

COMPOSE_ENV="${AEGIS_ENV_FILE:-/tmp/aegis-docker.env}"
BACKUP_FILE="${AEGIS_BACKUP_FILE:-/tmp/aegis-postgres-$(date -u +%Y%m%dT%H%M%SZ).sql}"

set -a
. "$COMPOSE_ENV"
set +a

docker exec \
  -e "PGPASSWORD=$POSTGRES_PASSWORD" \
  aegis-security-platform-postgres-1 \
  pg_dump -U aegis -d aegis \
  --format=plain \
  --no-owner \
  --no-privileges \
  >"$BACKUP_FILE"

chmod 600 "$BACKUP_FILE"
printf 'Backup written to %s\n' "$BACKUP_FILE"
