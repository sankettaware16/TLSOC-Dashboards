#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TLSOC — MISP indicator sync
# Pulls indicators (IPs, domains, hashes) from a MISP instance and writes them
# into TLSOC value lists for use by indicator-match detection rules.
#
# Usage:
#   # One-time sync
#   bash misp-sync.sh
#
#   # Cron (every 6 hours)
#   0 */6 * * * cd /opt/tlsocdistro && bash misp-sync.sh >> /var/log/tlsoc-misp-sync.log 2>&1
#
# Configuration: set these environment variables (or add them to .env):
#   MISP_URL          — MISP instance URL (e.g. https://misp.example.edu)
#   MISP_API_KEY      — MISP API key (from MISP → User → Auth key)
#   TLSOC_URL         — TLSOC Dashboards URL (default: https://localhost:5601)
#   TLSOC_USER        — TLSOC admin username (default: admin)
#   TLSOC_PASSWORD    — TLSOC admin password (reads from .env OPENSEARCH_ADMIN_PASSWORD if not set)
#   MISP_TAGS         — comma-separated MISP event tags to filter (optional, default: all)
#   MISP_DAYS         — only pull indicators from the last N days (default: 30)
set -euo pipefail

# ---- Load config ----
if [ -f .env ]; then
  set -a; source .env; set +a
fi

MISP_URL="${MISP_URL:?Set MISP_URL (e.g. https://misp.example.edu)}"
MISP_API_KEY="${MISP_API_KEY:?Set MISP_API_KEY (from MISP → User → Auth key)}"
TLSOC_URL="${TLSOC_URL:-https://localhost:5601}"
TLSOC_USER="${TLSOC_USER:-admin}"
TLSOC_PASSWORD="${TLSOC_PASSWORD:-${OPENSEARCH_ADMIN_PASSWORD:-}}"
[ -z "$TLSOC_PASSWORD" ] && { echo "[!] Set TLSOC_PASSWORD or OPENSEARCH_ADMIN_PASSWORD"; exit 1; }
MISP_DAYS="${MISP_DAYS:-30}"

TIMESTAMP=$(date -u -d "-${MISP_DAYS} days" +%s 2>/dev/null || date -u -v-${MISP_DAYS}d +%s)

echo "[+] TLSOC MISP Sync — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "    MISP:  $MISP_URL"
echo "    TLSOC: $TLSOC_URL"
echo "    Window: last ${MISP_DAYS} days"

# ---- Helper: call MISP REST API ----
misp_curl() {
  curl -sk -H "Authorization: $MISP_API_KEY" \
       -H "Accept: application/json" \
       -H "Content-Type: application/json" \
       "$@"
}

# ---- Helper: call TLSOC value-lists API ----
tlsoc_curl() {
  curl -sk -u "${TLSOC_USER}:${TLSOC_PASSWORD}" \
       -H "Content-Type: application/json" \
       -H "osd-xsrf: true" \
       "$@"
}

# ---- Fetch indicators from MISP ----
# Using the restSearch endpoint to get attributes (indicators).
SEARCH_BODY="{\"returnFormat\":\"json\",\"type\":[\"ip-src\",\"ip-dst\",\"domain\",\"hostname\",\"md5\",\"sha1\",\"sha256\",\"url\"],\"timestamp\":\"${TIMESTAMP}\",\"enforceWarninglist\":true,\"limit\":10000"

if [ -n "${MISP_TAGS:-}" ]; then
  # Convert comma-separated tags to JSON array
  TAG_JSON=$(echo "$MISP_TAGS" | sed 's/,/","/g' | sed 's/^/["/' | sed 's/$/"]/')
  SEARCH_BODY="${SEARCH_BODY},\"tags\":${TAG_JSON}"
fi
SEARCH_BODY="${SEARCH_BODY}}"

echo "[+] Fetching indicators from MISP…"
MISP_RESPONSE=$(misp_curl -X POST "${MISP_URL}/attributes/restSearch" -d "$SEARCH_BODY")

# Check for errors
if echo "$MISP_RESPONSE" | grep -q '"errors"'; then
  echo "[!] MISP API error:"
  echo "$MISP_RESPONSE" | head -5
  exit 1
fi

# ---- Parse indicators by type ----
# Group indicators into value lists: malicious-ips, malicious-domains, malicious-hashes, malicious-urls
parse_indicators() {
  local TYPE_FILTER="$1"
  echo "$MISP_RESPONSE" | grep -oP '"type":"'"$TYPE_FILTER"'","category":"[^"]*","value":"[^"]*"' \
    | grep -oP '"value":"[^"]*"' | sed 's/"value":"//;s/"$//' | sort -u
}

IP_LIST=$(parse_indicators 'ip-\(src\|dst\)')
DOMAIN_LIST=$(parse_indicators '\(domain\|hostname\)')
HASH_LIST=$(parse_indicators '\(md5\|sha1\|sha256\)')
URL_LIST=$(parse_indicators 'url')

IP_COUNT=$(echo "$IP_LIST" | grep -c . || true)
DOMAIN_COUNT=$(echo "$DOMAIN_LIST" | grep -c . || true)
HASH_COUNT=$(echo "$HASH_LIST" | grep -c . || true)
URL_COUNT=$(echo "$URL_LIST" | grep -c . || true)

echo "[+] Parsed: ${IP_COUNT} IPs, ${DOMAIN_COUNT} domains, ${HASH_COUNT} hashes, ${URL_COUNT} URLs"

# ---- Upsert each value list into TLSOC ----
upsert_list() {
  local NAME="$1"
  local TYPE="$2"
  local VALUES="$3"
  local DESCRIPTION="$4"

  [ -z "$VALUES" ] && { echo "    $NAME: 0 indicators, skipping"; return; }

  # Convert newline-separated values to JSON array
  VALUES_JSON=$(echo "$VALUES" | awk '{printf "\"%s\",", $0}' | sed 's/,$//')
  COUNT=$(echo "$VALUES" | grep -c . || true)

  # Check if the list already exists
  EXISTING=$(tlsoc_curl "${TLSOC_URL}/api/tlsoc/value_lists" 2>/dev/null)
  LIST_ID=$(echo "$EXISTING" | grep -oP "\"id\":\"[^\"]*\",\"name\":\"${NAME}\"" | grep -oP '"id":"[^"]*"' | sed 's/"id":"//;s/"$//' || true)

  if [ -n "$LIST_ID" ]; then
    # Update existing list
    tlsoc_curl -X PUT "${TLSOC_URL}/api/tlsoc/value_lists/${LIST_ID}" \
      -d "{\"name\":\"${NAME}\",\"type\":\"${TYPE}\",\"description\":\"${DESCRIPTION}\",\"values\":[${VALUES_JSON}]}" \
      >/dev/null 2>&1
    echo "    $NAME: updated ($COUNT indicators)"
  else
    # Create new list
    tlsoc_curl -X POST "${TLSOC_URL}/api/tlsoc/value_lists" \
      -d "{\"name\":\"${NAME}\",\"type\":\"${TYPE}\",\"description\":\"${DESCRIPTION}\",\"values\":[${VALUES_JSON}]}" \
      >/dev/null 2>&1
    echo "    $NAME: created ($COUNT indicators)"
  fi
}

echo "[+] Syncing to TLSOC value lists…"
upsert_list "misp-malicious-ips" "ip" "$IP_LIST" "Malicious IPs from MISP (auto-synced)"
upsert_list "misp-malicious-domains" "keyword" "$DOMAIN_LIST" "Malicious domains from MISP (auto-synced)"
upsert_list "misp-malicious-hashes" "keyword" "$HASH_LIST" "Malicious file hashes from MISP (auto-synced)"
upsert_list "misp-malicious-urls" "keyword" "$URL_LIST" "Malicious URLs from MISP (auto-synced)"

echo "[+] MISP sync complete — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
