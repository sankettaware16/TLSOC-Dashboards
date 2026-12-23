# TLSOC Notifications Guide

TLSOC detection rules compile to OpenSearch Alerting monitors. When a monitor triggers,
it can send notifications via Slack, email, or custom webhooks using OpenSearch's built-in
notification system.

## How It Works

```
Detection rule fires → Alerting monitor triggers → Notification action → Slack/email/webhook
```

Each monitor can have one or more **actions** that fire when the trigger condition is met.
Actions reference a **notification channel** (destination) and a **message template**.

---

## Setting Up Notification Channels

All commands below run from the `tlsocdistro/` directory. Source credentials first:

```bash
set -a; source .env; set +a
```

### Slack (Incoming Webhook)

**Step 1 — Create a Slack webhook:**
1. Go to https://api.slack.com/apps → Create New App → From Scratch
2. Add "Incoming Webhooks" feature → Activate → Add New Webhook to Workspace
3. Choose the channel → Copy the webhook URL

**Step 2 — Register the channel in OpenSearch:**

```bash
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X POST "https://localhost:9200/_plugins/_notifications/configs" \
  -d '{
    "config_id": "slack-soc-alerts",
    "name": "SOC Alerts Slack",
    "config": {
      "name": "SOC Alerts Slack",
      "description": "TLSOC alert notifications",
      "config_type": "slack",
      "is_enabled": true,
      "slack": {
        "url": "https://hooks.example.com/services/YOUR/SLACK/WEBHOOK"
      }
    }
  }'
```

### Email (SMTP)

**Step 1 — Register the SMTP sender:**

```bash
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X POST "https://localhost:9200/_plugins/_notifications/configs" \
  -d '{
    "config_id": "smtp-sender",
    "name": "TLSOC SMTP",
    "config": {
      "name": "TLSOC SMTP",
      "description": "SMTP sender for alert emails",
      "config_type": "smtp_account",
      "is_enabled": true,
      "smtp_account": {
        "host": "smtp.example.edu",
        "port": 587,
        "method": "start_tls",
        "from_address": "tlsoc-alerts@example.edu"
      }
    }
  }'
```

**Step 2 — Create an email channel:**

```bash
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X POST "https://localhost:9200/_plugins/_notifications/configs" \
  -d '{
    "config_id": "email-soc-team",
    "name": "SOC Team Email",
    "config": {
      "name": "SOC Team Email",
      "description": "SOC team email group",
      "config_type": "email_group",
      "is_enabled": true,
      "email_group": {
        "recipient_list": [
          {"recipient": "soc-team@example.edu"},
          {"recipient": "soc-manager@example.edu"}
        ]
      }
    }
  }'
```

### Custom Webhook

For Microsoft Teams, PagerDuty, or any HTTP endpoint:

```bash
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X POST "https://localhost:9200/_plugins/_notifications/configs" \
  -d '{
    "config_id": "webhook-pagerduty",
    "name": "PagerDuty",
    "config": {
      "name": "PagerDuty",
      "description": "PagerDuty integration",
      "config_type": "webhook",
      "is_enabled": true,
      "webhook": {
        "url": "https://events.pagerduty.com/v2/enqueue",
        "header_params": {
          "Content-Type": "application/json"
        }
      }
    }
  }'
```

---

## Connecting Detection Rules to Notifications

TLSOC detection rules compile to OpenSearch Alerting monitors. Each monitor's trigger
has an `actions` array. To add a notification to a detection rule:

### Option A — Via the OpenSearch API

After creating a detection rule in TLSOC, find its monitor and add an action:

```bash
# List monitors to find your rule's monitor ID
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  "https://localhost:9200/_plugins/_alerting/monitors/_search" \
  -H 'Content-Type: application/json' \
  -d '{"query":{"match_all":{}},"size":10}'

# Update the monitor to add a notification action to its trigger.
# Replace MONITOR_ID, TRIGGER_ID, and the channel_id with your values.
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_alerting/monitors/MONITOR_ID" \
  -d '{
    ... existing monitor body ...,
    "triggers": [{
      ... existing trigger ...,
      "actions": [{
        "name": "Notify SOC",
        "destination_id": "slack-soc-alerts",
        "message_template": {
          "source": "TLSOC Alert: {{ctx.trigger.name}} fired on {{ctx.monitor.name}}. Severity: {{ctx.trigger.severity}}. {{ctx.results.0.hits.total.value}} matching events."
        },
        "subject_template": {
          "source": "TLSOC: {{ctx.trigger.name}}"
        }
      }]
    }]
  }'
```

### Option B — Via the Alerting UI

If the OpenSearch Alerting Dashboards plugin is available:
1. Go to Alerting → Monitors → select your monitor
2. Edit the trigger → Add Action
3. Select the notification channel → customize the message template

---

## Message Template Variables

Use these in your notification messages:

| Variable | Value |
|----------|-------|
| `{{ctx.monitor.name}}` | Monitor (detection rule) name |
| `{{ctx.trigger.name}}` | Trigger name |
| `{{ctx.trigger.severity}}` | Severity level |
| `{{ctx.results.0.hits.total.value}}` | Number of matching events |
| `{{ctx.periodStart}}` | Check window start |
| `{{ctx.periodEnd}}` | Check window end |

---

## Listing Channels

```bash
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  "https://localhost:9200/_plugins/_notifications/configs"
```

## Testing a Channel

```bash
# Send a test notification
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X POST "https://localhost:9200/_plugins/_notifications/feature/test/slack-soc-alerts" \
  -d '{"event_source":{"title":"TLSOC Test","severity":"info","reference_id":"test"}}'
```
