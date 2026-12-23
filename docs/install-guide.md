# TLSOC Installation Guide

## Prerequisites

- **Docker** (20.10+) and **Docker Compose v2**
- **Linux host** (Ubuntu 22.04+ recommended; tested on Debian, RHEL/Rocky 9)
- **4 GB RAM** minimum (8 GB recommended for production)
- **openssl** (for TLS certificate generation)
- Network access from endpoints to this host on port **9094** (Kafka/syslog)

## Quick Start

```bash
# Download the distribution kit
curl -LO https://github.com/sankettaware16/OpenSearch-Dashboards/releases/latest/download/tlsocdistro.tar.gz
tar xzf tlsocdistro.tar.gz && cd tlsocdistro-*

# Install (generates credentials, starts all services)
bash install.sh
```

The installer will:
1. Generate unique admin, kibanaserver, and cookie encryption passwords
2. Auto-detect the host's LAN IP for Kafka advertising
3. Generate a self-signed TLS certificate for HTTPS
4. Start OpenSearch, TLSOC Dashboards, Kafka, and Logstash
5. Load the ECS index template and 90-day retention policy

## Post-Install

Open **https://\<HOST_IP\>:5601/** in your browser.
- Accept the self-signed certificate warning (Advanced → Continue)
- Log in with **admin** and the password shown during install (also saved in `.env`)

## Onboarding Endpoints

Run the onboarding script on each server you want to monitor:
```bash
bash tlsoc-onboard.sh
```
This configures rsyslog to forward logs via Kafka to your TLSOC instance.

## Configuration

All settings are in `.env`:

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENSEARCH_ADMIN_PASSWORD` | Admin login password | Auto-generated |
| `KIBANASERVER_PASSWORD` | Internal dashboards→OpenSearch auth | Auto-generated |
| `COOKIE_PASSWORD` | Session cookie encryption key | Auto-generated |
| `DASHBOARDS_PORT` | HTTPS port for the web UI | `5601` |
| `OPENSEARCH_HEAP` | OpenSearch JVM heap | `1g` |
| `PARSER_OUTPUT_DIR` | Where the FOSS SOC Engine writes parsed logs | `/var/log/soc_output` |
| `HOST_IP` | LAN IP advertised to endpoints | Auto-detected |

## Production Hardening

1. **Replace the self-signed certificate** with a real one from your CA:
   - Place `tlsoc-dashboards.crt` and `tlsoc-dashboards.key` in `certs/dashboards/`
   - Restart: `docker compose restart tlsoc-dashboards`

2. **Firewall Kafka (port 9094)** to your campus/endpoint network only — it uses PLAINTEXT

3. **Set OpenSearch heap** in `.env` based on available RAM (rule of thumb: 50% of host RAM, max 32g)

4. **Back up regularly**: `bash backup.sh` (see Operator Guide)
