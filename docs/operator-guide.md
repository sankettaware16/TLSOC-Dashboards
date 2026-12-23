# TLSOC Operator Guide

## Service Architecture

```
Endpoints → rsyslog → Kafka:9094 → FOSS SOC Engine → Logstash → OpenSearch → TLSOC Dashboards
```

| Container | Port | Purpose |
|-----------|------|---------|
| `tlsoc-opensearch` | 9200 (internal) | Search engine and data store |
| `tlsoc-dashboards` | 5601 (HTTPS) | Web UI |
| `tlsoc-kafka` | 9094 (external) | Log ingestion from endpoints |
| `tlsoc-logstash` | — | Reads parsed logs, writes to OpenSearch |

## Common Operations

### Check status
```bash
docker compose ps
docker compose logs -f --tail 50 tlsoc-dashboards
```

### Restart a service
```bash
docker compose restart tlsoc-dashboards
```

### Upgrade (minor version)
```bash
bash upgrade.sh
```
This backs up config, pulls the latest image, and restarts all services. Data volumes
are preserved — your cases, detections, alerts, and indices survive the upgrade.

### Upgrade from v1.x to v2.0

v2.0 is a major release. Follow these steps:

1. **Back up first** (critical — major upgrades are not reversible):
   ```bash
   bash backup.sh
   # Also save a copy of .env and docker-compose.yml outside the distro directory
   cp .env ~/tlsoc-backup-pre-v2.env
   ```

2. **Download the v2.0 distribution kit:**
   ```bash
   curl -LO https://github.com/sankettaware16/TLSOC-Dashboards/releases/download/v2.0.0/tlsocdistro.tar.gz
   tar xzf tlsocdistro.tar.gz
   ```

3. **Merge your .env** — copy your credentials from the old `.env` into the new one:
   ```bash
   # The new .env.example may have new variables. Keep your existing passwords:
   grep '^OPENSEARCH_ADMIN_PASSWORD=' ~/tlsoc-backup-pre-v2.env
   grep '^COOKIE_PASSWORD=' ~/tlsoc-backup-pre-v2.env
   # Paste those values into the new .env
   ```

4. **Run the upgrade:**
   ```bash
   bash upgrade.sh
   ```
   The script detects the major version jump and asks for confirmation.

5. **Verify:**
   ```bash
   docker compose ps          # all 4 services healthy
   curl -sk https://localhost:5601/app/login  # returns 200
   ```

**What changes in v2.0:**
- Credential generation at install time (no more hardcoded defaults)
- Port 9200 locked to internal Docker network
- Healthchecks on all services
- New CI/CD and release automation
- Saved-object migration baselines for all TLSOC types

**What is preserved:**
- All OpenSearch data (indices, cases, detections, alerts) in Docker volumes
- Your `.env` credentials
- TLS certificates in `certs/`

### Backup
```bash
bash backup.sh
```
Backs up: `.env`, dashboards config, TLS certs, and an OpenSearch snapshot.
Backups are stored in `backups/<timestamp>/`.

### Uninstall
```bash
bash uninstall.sh
```
Stops containers. Data volumes are preserved unless you explicitly remove them.

## Log Retention

The default ISM policy retains `fosstlsoc-logs-*` indices for 90 days, then deletes them.
To change: edit `opensearch/fosstlsoc-ism-policy.json` and re-run install.sh (or PUT the
policy via the Dev Tools console).

## Troubleshooting

### Dashboards won't start
```bash
docker logs tlsoc-dashboards --tail 50
```
Common causes:
- OpenSearch not ready yet (wait a minute)
- Kibanaserver password mismatch (re-run `install.sh`)
- Certificate files missing (re-run `install.sh`)

### No logs appearing
1. Check if the FOSS SOC Engine is running and writing to `$PARSER_OUTPUT_DIR`
2. Check Logstash: `docker logs tlsoc-logstash --tail 20`
3. Verify endpoints are sending to `<HOST_IP>:9094`: `docker exec tlsoc-kafka /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic syslog --from-beginning --max-messages 5`

### OpenSearch out of disk
```bash
docker exec tlsoc-opensearch curl -sk -u admin:$OPENSEARCH_ADMIN_PASSWORD https://localhost:9200/_cat/indices?v
```
Delete old indices or reduce retention in the ISM policy.
