# Changelog

All notable changes to TLSOC are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Phase 6: Professional distribution — credential generation, locked ports, healthchecks,
  CI/CD workflows, issue templates, changelog, upgrade/backup/uninstall scripts
- LDAPS production config template with certificate validation and AD support
- SAML 2.0 config template with full IdP integration instructions
- OpenID Connect config template for Keycloak, Azure AD, Google Workspace
- Notification channels guide — Slack, email, and webhook alerting for detection rules
- MISP threat intel sync script — automatic IOC ingestion into value lists
- Threat Intel guide — value lists, MISP integration, indicator-match detection rules
- Major-version upgrade detection in upgrade.sh with confirmation prompt
- Detailed v1.x → v2.0 upgrade path documentation in operator guide

## [1.3.1] — 2026-08-05

### Added
- Index management UI via vendored upstream plugin (D-017)
- One-click index housekeeping without Dev Tools console
- Nav link "Index management" in Manage workspace below Data views

## [1.3.0] — 2026-07-27

### Added
- First public release of TLSOC (OpenSearch edition)
- SOC Overview cockpit with onboarding flow
- Detection builder (no-code detection rules → OpenSearch alerting monitors)
- Investigation workspace with case management
- Alert management with override system
- User directory for SOC team management
- Workspace-based multi-tenancy (D-014)
- Security dashboards plugin (stock, vendored)
- HTTPS by default with self-signed certificates
- One-click Docker Compose installer
- Endpoint onboarding script (rsyslog → Kafka)
- ECS index template + 90-day ISM retention policy
- LDAP/AD authentication via OpenSearch engine-side config (D-016)
- TLSOC branding (purple theme, shield logo, custom login)

### Changed
- Hard fork from OpenSearch Dashboards 2.19.0 (3.8.0 dev)
- Stripped non-security apps (visualize, timelion, etc.)
- SOC-focused navigation tree

## [1.2.0] — 2026-07-20

### Added
- Investigation workspace and case management
- Alert override system
- User directory

## [1.1.0] — 2026-07-13

### Added
- Detection builder (monitors + conditions UI)
- SOC Overview cockpit

## [1.0.0] — 2026-07-06

### Added
- Initial hard fork with TLSOC branding and strip-down
- Purple dark theme
