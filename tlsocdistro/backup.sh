#!/usr/bin/env bash
# TLSOC backup — snapshots OpenSearch data + config files.
# Run from the tlsocdistro directory.
set -e

echo "[+] TLSOC Backup"

if [ ! -f .env ]; then
  echo "[!] No .env found — are you in the tlsocdistro directory?"
  exit 1
fi
set -a; source .env; set +a

BACKUP_DIR="backups/$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

# ---- Config files ----
echo "[+] Backing up configuration…"
cp .env "$BACKUP_DIR/env.bak"
cp dashboards/opensearch_dashboards.yml "$BACKUP_DIR/opensearch_dashboards.yml.bak"
[ -f dashboards/opensearch_dashboards.generated.yml ] && \
  cp dashboards/opensearch_dashboards.generated.yml "$BACKUP_DIR/opensearch_dashboards.generated.yml.bak"
cp -r certs/ "$BACKUP_DIR/certs/" 2>/dev/null || true

# ---- OpenSearch snapshot (if cluster is running) ----
os_curl() { docker exec -i tlsoc-opensearch curl -sk -u "admin:${OPENSEARCH_ADMIN_PASSWORD}" "$@"; }

if docker ps --format '{{.Names}}' | grep -qx tlsoc-opensearch; then
  echo "[+] Creating OpenSearch snapshot repository…"
  os_curl -H 'Content-Type: application/json' \
    -X PUT "https://localhost:9200/_snapshot/tlsoc-backup" \
    -d '{"type":"fs","settings":{"location":"/usr/share/opensearch/data/snapshots"}}' >/dev/null 2>&1 || true

  SNAP_NAME="backup-$(date -u +%Y%m%d-%H%M%S)"
  echo "[+] Taking snapshot: $SNAP_NAME…"
  os_curl -H 'Content-Type: application/json' \
    -X PUT "https://localhost:9200/_snapshot/tlsoc-backup/$SNAP_NAME?wait_for_completion=true" \
    -d '{"indices":"*","include_global_state":true}' 2>/dev/null | grep -o '"state":"[^"]*"' || true
  echo "    Snapshot stored in the OpenSearch data volume."
else
  echo "[!] OpenSearch is not running — skipping data snapshot (config still backed up)."
fi

echo "[+] Backup saved to: $BACKUP_DIR/"
echo "    To restore: see docs/operator-guide.md"
