# TLSOC Threat Intelligence Guide

TLSOC's Threat Intel section manages **value lists** — collections of indicators of compromise
(IOCs) like malicious IPs, domains, and file hashes. These lists power **indicator-match
detection rules**, which alert when any event in your logs matches an indicator.

## How It Works

```
Indicators (IOCs) → Value lists → Indicator-match detection rule → Alert on match
```

1. **Value lists** store IOCs as searchable documents in a dedicated OpenSearch index
2. **Indicator-match detection rules** compare incoming log events against value lists
3. When a match is found, an **alert** is generated in the triage queue

---

## Managing Value Lists

### Via the UI

Navigate to **Threat Intel** in the TLSOC sidebar:

- **Create a list:** Click "New value list" → name it, choose the type (IP, keyword), paste
  or upload indicators (one per line)
- **Edit a list:** Click a list → add/remove indicators → Save
- **Delete a list:** Select → Delete (removes the list and all its indicators)
- **Linked rules:** Each list shows how many detection rules reference it

### Via the API

```bash
set -a; source .env; set +a

# List all value lists
curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H "osd-xsrf: true" \
  "https://localhost:5601/api/tlsoc/value_lists"

# Create a value list
curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H "Content-Type: application/json" -H "osd-xsrf: true" \
  -X POST "https://localhost:5601/api/tlsoc/value_lists" \
  -d '{
    "name": "campus-blocklist",
    "type": "ip",
    "description": "Known malicious IPs targeting campus infrastructure",
    "values": ["203.0.113.50", "198.51.100.99", "192.0.2.1"]
  }'
```

---

## MISP Integration

[MISP](https://www.misp-project.org/) is an open-source threat intelligence platform widely
used in education and research networks. TLSOC ships a sync script that pulls indicators
from MISP into value lists automatically.

### Setup

**Step 1 — Get your MISP API key:**
1. Log in to your MISP instance
2. Go to your user profile → Auth key → copy the key

**Step 2 — Configure the sync:**

Add these to your `.env` file in the `tlsocdistro/` directory:

```bash
# MISP integration
MISP_URL=https://misp.example.edu
MISP_API_KEY=your-misp-api-key-here
MISP_DAYS=30          # Pull indicators from the last N days
# MISP_TAGS=tlp:white,type:malware   # Optional: filter by event tags
```

**Step 3 — Run the sync:**

```bash
bash misp-sync.sh
```

This creates or updates four value lists:
- `misp-malicious-ips` — Source/destination IPs
- `misp-malicious-domains` — Domains and hostnames
- `misp-malicious-hashes` — MD5, SHA1, SHA256 file hashes
- `misp-malicious-urls` — Malicious URLs

**Step 4 — Automate with cron:**

```bash
# Sync every 6 hours
crontab -e
# Add:
0 */6 * * * cd /opt/tlsocdistro && bash misp-sync.sh >> /var/log/tlsoc-misp-sync.log 2>&1
```

---

## Creating an Indicator-Match Detection Rule

Once you have value lists populated (manually or via MISP), create detection rules that
match events against them:

1. Go to **Detections** → **Create rule**
2. Choose rule type: **Indicator match**
3. Configure:
   - **Index:** `fosstlsoc-logs-*` (your log index)
   - **Event field:** `source.ip` (the field to check)
   - **Value list:** select your indicator list (e.g., `misp-malicious-ips`)
   - **List field:** the matching field in the value list
4. Set severity and schedule → Save

The rule runs on a schedule, compares every event's `source.ip` against the indicator list,
and generates an alert for each match.

### Common indicator-match patterns

| Threat | Event field | Value list type |
|--------|-----------|-----------------|
| Malicious IPs | `source.ip` or `destination.ip` | IP list |
| Malicious domains | `dns.question.name` or `url.domain` | Keyword list |
| Known malware | `file.hash.sha256` | Keyword list |
| Phishing URLs | `url.original` | Keyword list |

---

## Other Threat Intel Sources

You can populate value lists from any source, not just MISP:

- **Manual entry:** Paste indicators into the UI (Threat Intel → New value list)
- **STIX/TAXII feeds:** Convert to a list of indicators and use the value-lists API
- **CSV files:** Extract the indicator column and POST to the API
- **Abuse.ch feeds:** Download blocklists and POST to the API:
  ```bash
  # Example: Feodo Tracker botnet C2 IPs
  curl -s https://feodotracker.abuse.ch/downloads/ipblocklist.txt \
    | grep -v '^#' | grep -v '^$' \
    | jq -Rs 'split("\n") | map(select(length > 0))' \
    > /tmp/feodo-ips.json

  curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
    -H "Content-Type: application/json" -H "osd-xsrf: true" \
    -X POST "https://localhost:5601/api/tlsoc/value_lists" \
    -d "{\"name\":\"feodo-c2-ips\",\"type\":\"ip\",\"description\":\"Feodo Tracker C2 IPs\",\"values\":$(cat /tmp/feodo-ips.json)}"
  ```
