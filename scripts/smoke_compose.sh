#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="infra/docker-compose.yml"
BEFORE_HASH=$(find demo_app -type f -not -path '*/__pycache__/*' -not -name '*.db' | sort | xargs shasum -a 256 | shasum -a 256)

cleanup() {
  docker compose -f "$COMPOSE_FILE" down -v || true
}
trap cleanup EXIT

docker compose -f "$COMPOSE_FILE" up -d --build

echo "Waiting for service health..."
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:8100/health >/dev/null; then
    break
  fi
  sleep 2
done

echo "Triggering seeded bugs..."
curl -s -X POST "http://127.0.0.1:8000/orders?product_id=9999&quantity=1" >/dev/null || true
curl -s "http://127.0.0.1:8000/orders/9999" >/dev/null || true

echo "Polling /incidents..."
for _ in $(seq 1 30); do
  OUT=$(curl -sf -H "X-API-Key: ${SERVICE_API_KEY}" http://127.0.0.1:8100/incidents)
  if echo "$OUT" | grep -qE "PENDING_APPROVAL|NEEDS_ATTENTION"; then
    echo "Incident processed: $OUT"
    break
  fi
  sleep 2
done

echo "Stats:"
curl -sf -H "X-API-Key: ${SERVICE_API_KEY}" http://127.0.0.1:8100/stats

AFTER_HASH=$(find demo_app -type f -not -path '*/__pycache__/*' -not -name '*.db' | sort | xargs shasum -a 256 | shasum -a 256)
if [ "$BEFORE_HASH" != "$AFTER_HASH" ]; then
  echo "ERROR: Target repository was modified!" >&2
  exit 1
fi
echo "Verified target repository hash is unchanged."
