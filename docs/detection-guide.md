# TLSOC Detection Guide

## Overview

TLSOC uses OpenSearch Alerting monitors as its detection engine (D-008). Each detection rule
you create in the UI becomes an alerting monitor that runs on a schedule, queries your log
indices, and fires alerts when conditions match.

## Creating a Detection Rule

1. Navigate to **SOC** → **Detection Rules** in the sidebar
2. Click **Create Rule**
3. Fill in:
   - **Name**: descriptive name (e.g. "Brute force SSH login")
   - **Description**: what this rule detects and why it matters
   - **Index pattern**: which indices to query (e.g. `fosstlsoc-logs-*`)
   - **Schedule**: how often to check (e.g. every 5 minutes)
   - **Condition**: the query logic (field matches, thresholds, aggregations)
4. Click **Save** — this creates an OpenSearch alerting monitor

## Rule Examples

### High volume of failed logins
- Index: `fosstlsoc-logs-*`
- Schedule: every 5 minutes
- Condition: `event.action:"authentication_failure"` count > 10 in 5 minutes, grouped by `source.ip`

### DNS to known-bad domain
- Index: `fosstlsoc-logs-*`
- Schedule: every 1 minute
- Condition: `dns.question.name` matches threat intel list

## Managing Alerts

Fired alerts appear in **SOC** → **Alerts**. You can:
- Acknowledge alerts
- Apply overrides (suppress known false positives)
- Escalate to an investigation

## Alert Overrides

Override rules suppress alerts that match a pattern (e.g. "ignore authentication_failure from
the monitoring subnet 10.0.100.0/24"). Create overrides in **SOC** → **Alert Overrides**.
