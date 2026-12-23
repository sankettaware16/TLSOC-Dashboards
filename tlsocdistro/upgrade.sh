#!/usr/bin/env bash
# TLSOC upgrade — pulls the latest image and restarts services.
# Data is preserved in Docker volumes. Run from the tlsocdistro directory.
set -e

echo "[+] TLSOC Upgrade"

if [ ! -f .env ]; then
  echo "[!] No .env found — are you in the tlsocdistro directory?"
  exit 1
fi
set -a; source .env; set +a

# ---- Version check ----
CURRENT_VERSION=""
if docker inspect tlsoc-dashboards >/dev/null 2>&1; then
  CURRENT_VERSION=$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' tlsoc-dashboards 2>/dev/null || echo "")
fi
if [ -n "$CURRENT_VERSION" ]; then
  echo "[+] Current version: $CURRENT_VERSION"
  CURRENT_MAJOR=$(echo "$CURRENT_VERSION" | cut -d. -f1)
  TARGET_TAG=$(echo "$TLSOC_DASHBOARDS_IMAGE" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || echo "")
  if [ -n "$TARGET_TAG" ]; then
    TARGET_MAJOR=$(echo "$TARGET_TAG" | cut -d. -f1)
    echo "[+] Target version:  $TARGET_TAG"
    if [ "$CURRENT_MAJOR" != "$TARGET_MAJOR" ]; then
      echo ""
      echo "[!] MAJOR VERSION JUMP detected ($CURRENT_VERSION → $TARGET_TAG)."
      echo "    Major upgrades may include breaking changes."
      echo "    Read the CHANGELOG and upgrade guide before proceeding."
      echo ""
      read -r -p "    Continue? [y/N] " CONFIRM
      [ "$CONFIRM" != "y" ] && [ "$CONFIRM" != "Y" ] && { echo "    Upgrade cancelled."; exit 0; }
    fi
  fi
fi

# ---- Backup before upgrade ----
if [ -f backup.sh ]; then
  echo "[+] Running pre-upgrade backup…"
  bash backup.sh
fi

# ---- Pull the latest image ----
echo "[+] Pulling latest TLSOC Dashboards image…"
docker pull "$TLSOC_DASHBOARDS_IMAGE"

# ---- Regenerate dashboards config (in case the template changed) ----
COOKIE_PASSWORD="${COOKIE_PASSWORD:-CHANGE-THIS-32+char-cookie-encryption-key-for-tlsoc-prod}"
sed -e "s|__COOKIE_PASSWORD__|${COOKIE_PASSWORD}|g" \
    dashboards/opensearch_dashboards.yml > dashboards/opensearch_dashboards.generated.yml

# ---- Restart services ----
echo "[+] Restarting TLSOC services…"
docker compose down
docker compose up -d opensearch tlsoc-dashboards kafka

# ---- Wait for OpenSearch ----
echo "[+] Waiting for OpenSearch…"
for attempt in $(seq 1 60); do
  if docker exec -i tlsoc-opensearch curl -sk -u "admin:${OPENSEARCH_ADMIN_PASSWORD}" https://localhost:9200 >/dev/null 2>&1; then
    echo "    OpenSearch ready"
    break
  fi
  sleep 5
done

# ---- Load template + ISM (may have been updated) ----
echo "[+] Loading index template…"
docker exec -i tlsoc-opensearch curl -sk -u "admin:${OPENSEARCH_ADMIN_PASSWORD}" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_index_template/fosstlsoc-logs" \
  --data-binary @- < opensearch/fosstlsoc-index-template.json >/dev/null

echo "[+] Starting Logstash…"
docker compose up -d logstash

# ---- Wait for Dashboards ----
echo "[+] Waiting for TLSOC Dashboards…"
for attempt in $(seq 1 24); do
  CODE=$(curl -sk -o /dev/null -w "%{http_code}" "https://localhost:${DASHBOARDS_PORT}/app/login" 2>/dev/null || true)
  [ "$CODE" = "200" ] && break
  sleep 5
done

echo "[+] Upgrade complete."
echo "    Dashboards: https://$(grep '^HOST_IP=' .env | cut -d= -f2):${DASHBOARDS_PORT}/"
echo "    Check: docker compose ps"
