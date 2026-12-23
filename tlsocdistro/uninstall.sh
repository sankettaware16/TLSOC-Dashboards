#!/usr/bin/env bash
# TLSOC uninstall — stops and removes containers. Data volumes are preserved by default.
set -e

echo "[+] TLSOC Uninstall"
echo ""
echo "This will stop and remove all TLSOC containers."
echo "Data volumes are PRESERVED by default (your indices and dashboards are safe)."
echo ""
read -rp "Continue? [y/N] " CONFIRM
[[ "$CONFIRM" =~ ^[yY] ]] || { echo "Cancelled."; exit 0; }

echo "[+] Stopping TLSOC services…"
docker compose down 2>/dev/null || true

# Remove containers even if compose file changed
for C in tlsoc-opensearch tlsoc-dashboards tlsoc-kafka tlsoc-logstash; do
  docker rm -f "$C" 2>/dev/null || true
done

echo "[+] Containers removed. Data volumes preserved."
echo ""
read -rp "Also remove data volumes (DESTROYS all indexed data)? [y/N] " DESTROY
if [[ "$DESTROY" =~ ^[yY] ]]; then
  echo "[!] Removing data volumes…"
  docker compose down -v 2>/dev/null || true
  echo "    Volumes removed."
else
  echo "    Volumes kept. Re-run install.sh to start fresh with existing data."
fi

echo "[+] TLSOC uninstalled."
