# TLSOC Architecture

## Overview

TLSOC is a hard fork of OpenSearch Dashboards, purpose-built as a Security Operations Center
(SOC) platform for universities. It replaces the general-purpose analytics UI with a focused
SOC workflow: detection rules, alert management, case management, and an overview cockpit.

## Stack

```
┌─────────────────────────────────────────────────────────────┐
│                     TLSOC Dashboards                         │
│  (hard fork of OpenSearch Dashboards + SOC plugins)          │
│  • Overview cockpit    • Detection builder                   │
│  • Alert management    • Case management                     │
│  • User directory      • Index management                    │
└───────────────────────────┬─────────────────────────────────┘
                            │ HTTPS (kibanaserver user)
┌───────────────────────────┴─────────────────────────────────┐
│                      OpenSearch                              │
│  (unmodified upstream — search engine + security plugin)     │
│  • Log indices (fosstlsoc-logs-*)                            │
│  • Alerting monitors (detection rules)                       │
│  • Saved objects (cases, rules, overrides, users)            │
│  • ISM retention policies                                    │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────┴─────────────────────────────────┐
│                      Logstash                                │
│  (reads parsed ECS JSON, writes to OpenSearch)               │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────┴─────────────────────────────────┐
│                   FOSS SOC Engine                             │
│  (runs on host — parses raw syslog → ECS JSON)               │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────┴─────────────────────────────────┐
│                       Kafka                                   │
│  (receives syslog from endpoints on port 9094)               │
└─────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

| ID | Decision | Rationale |
|----|----------|-----------|
| D-001 | Hard fork, not a plugin | Full control over navigation, branding, and feature removal |
| D-002 | Don't modify OpenSearch | Keep the backend as an unmodified upstream dependency |
| D-008 | Alerting monitors as detection | Reuse existing OpenSearch alerting infrastructure |
| D-014 | Workspace-based tenancy | Native multi-tenant isolation without custom RBAC |
| D-015 | Stock security plugin | Apache-2.0 vendored, not forked — reduces maintenance |

## Plugin Architecture

TLSOC's features are implemented as OSD plugins in `src/plugins/tlsoc/`:
- **Overview**: the SOC cockpit with onboarding flow and log statistics
- **Detection Rules**: no-code rule builder → OpenSearch alerting monitors
- **Alert Management**: alert inbox with override system
- **Case Management**: investigation tracking with case lifecycle
- **User Directory**: SOC team member management

Vendored plugins (frozen snapshots, not modified):
- `security-dashboards-plugin`: authentication, authorization, login UI
- `index-management-dashboards-plugin`: index housekeeping UI
