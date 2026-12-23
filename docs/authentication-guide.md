# TLSOC Authentication Guide

TLSOC supports three authentication methods, all configured engine-side in OpenSearch's
security plugin. The Dashboards config only needs to know which method the browser should use.

| Method | Use case | Dashboards auth.type |
|--------|----------|---------------------|
| Basic (internal users) | Default, small teams | `basicauth` |
| LDAP / Active Directory | University directory | `basicauth` |
| SAML 2.0 | SSO via Shibboleth, Azure AD, Okta | `saml` |
| OpenID Connect | SSO via Keycloak, Azure AD, Google | `openid` |

---

## 1. Basic Authentication (default)

Out of the box, TLSOC uses OpenSearch's internal user database. The admin account is
created at install time with a generated password (saved in `.env`).

### Adding users

```bash
# Source credentials
set -a; source .env; set +a

# Create a user with a SOC role
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_security/api/internalusers/analyst1" \
  -d '{
    "password": "SecurePass#2026!",
    "backend_roles": ["tlsoc_l1"],
    "attributes": { "tlsoc_role": "l1-soc-analyst" }
  }'
```

### TLSOC role mapping

| Backend role | TLSOC role | Access |
|-------------|-----------|--------|
| `admin` | Superuser | Full admin, user management |
| `tlsoc_manager` | SOC Manager | Cases, detections, all orgs |
| `tlsoc_l1` | L1 Analyst | Alerts, cases, investigations |
| `tlsoc_engineer` | Detection Engineer | Detection rules, threat intel |

---

## 2. LDAP / Active Directory (LDAPS)

LDAP authentication is configured in OpenSearch's security config, not in the Dashboards
config. The Dashboards auth type stays `basicauth` — the browser sends username/password,
Dashboards passes them to OpenSearch, and OpenSearch validates against LDAP.

### Setup

A ready-to-use config template is at `opensearch/ldap-config-example.yml` in the distro kit.

**Step 1 — Prepare your LDAP CA certificate:**

```bash
# Copy your LDAP server's CA cert into the distro
cp /path/to/ldap-ca.pem opensearch/ldap-ca.pem
```

**Step 2 — Edit the LDAP config:**

```bash
cp opensearch/ldap-config-example.yml opensearch/ldap-config.yml
# Edit opensearch/ldap-config.yml:
#   - Set hosts to your LDAP server(s)
#   - Set bind_dn and password (read-only service account)
#   - Set userbase and usersearch for your directory structure
#   - Set rolebase, rolesearch, rolename for group mapping
```

**Step 3 — Mount the files and apply:**

Add volumes to the `opensearch` service in `docker-compose.yml`:

```yaml
services:
  opensearch:
    volumes:
      # ... existing volumes ...
      - ./opensearch/ldap-ca.pem:/usr/share/opensearch/config/ldap-ca.pem:ro
```

Apply the config using `securityadmin.sh`:

```bash
docker exec -i tlsoc-opensearch \
  /usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh \
  -f /usr/share/opensearch/config/opensearch-security/config.yml \
  -icl -nhnv \
  -cacert /usr/share/opensearch/config/root-ca.pem \
  -cert /usr/share/opensearch/config/kirk.pem \
  -key /usr/share/opensearch/config/kirk-key.pem \
  -t config
```

Alternatively, copy your edited config into the container and apply:

```bash
docker cp opensearch/ldap-config.yml tlsoc-opensearch:/usr/share/opensearch/config/opensearch-security/config.yml
# Then run securityadmin.sh as above
```

**Step 4 — Map LDAP groups to TLSOC roles:**

```bash
# Map LDAP group "soc-analysts" to the readall + tlsoc_l1 role
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_security/api/rolesmapping/readall" \
  -d '{"backend_roles": ["soc-analysts"]}'
```

**Step 5 — Test the connection:**

```bash
# Test LDAP connectivity from inside the container
docker exec -i tlsoc-opensearch curl -sk -u "ldap-username:ldap-password" \
  https://localhost:9200/_plugins/_security/authinfo

# A successful response shows:
#   "user_name": "ldap-username"
#   "backend_roles": ["soc-analysts", ...]
```

### Troubleshooting LDAP

| Symptom | Cause | Fix |
|---------|-------|-----|
| "Authentication failed" | Wrong bind DN or password | Check `bind_dn` and `password` in config |
| "Connection refused" on :636 | LDAP server not reachable | Test: `docker exec tlsoc-opensearch curl -v ldaps://ldap.example.edu:636` |
| SSL handshake error | CA cert not trusted | Verify `pemtrustedcas_filepath` points to the correct CA; check cert is PEM, not DER |
| User authenticates but no roles | Group search misconfigured | Check `rolebase`, `rolesearch`, `rolename`; use `_plugins/_security/authinfo` to see returned roles |
| Existing admin locked out | LDAP config broke internal auth | The example keeps `internal_auth` at order 0 — admin still works; if removed, restore from backup |

### Active Directory specifics

For AD, change these in the LDAP config:
```yaml
usersearch: "(sAMAccountName={0})"
userbase: "CN=Users,DC=example,DC=edu"
rolesearch: "(member:1.2.840.113556.1.4.1941:={0})"  # recursive nested groups
```

---

## 3. SAML 2.0

SAML replaces the password login page with a redirect to your Identity Provider (Shibboleth,
Azure AD, Okta, Keycloak). Users click "Log in" → redirected to IdP → authenticated → returned
to TLSOC.

A ready-to-use config template is at `opensearch/saml-config-example.yml`.

### Setup

**Step 1 — Register TLSOC as a Service Provider with your IdP:**

- **Entity ID:** `https://tlsoc.example.edu` (or your TLSOC URL)
- **ACS URL:** `https://tlsoc.example.edu:5601/_opendistro/_security/saml/acs`
- **Logout URL:** `https://tlsoc.example.edu:5601/_opendistro/_security/saml/logout`
- Request your IdP to release: `NameID` and a `Role` attribute containing group memberships

**Step 2 — Edit the SAML config:**

```bash
cp opensearch/saml-config-example.yml opensearch/saml-config.yml
# Edit:
#   - idp.metadata_url → your IdP's metadata URL
#   - idp.entity_id → from the IdP metadata
#   - sp.entity_id → the entity ID you registered
#   - opensearch_dashboards_url → your TLSOC URL with port
#   - exchange_key → generate with: openssl rand -hex 32
#   - subject_key / roles_key → match your IdP's attribute names
```

**Step 3 — Apply the OpenSearch config** (same securityadmin.sh process as LDAP above).

**Step 4 — Update the Dashboards config:**

Add these lines to `dashboards/opensearch_dashboards.yml` (the template), then regenerate:

```yaml
opensearch_security.auth.type: "saml"
server.xsrf.allowlist: ["/_opendistro/_security/saml/acs", "/_opendistro/_security/saml/logout"]
```

Regenerate and restart:
```bash
sed -e "s|__COOKIE_PASSWORD__|${COOKIE_PASSWORD}|g" \
    dashboards/opensearch_dashboards.yml > dashboards/opensearch_dashboards.generated.yml
docker compose restart tlsoc-dashboards
```

**Step 5 — Map IdP groups to TLSOC roles** (same as LDAP Step 4).

---

## 4. OpenID Connect (OIDC)

OIDC works like SAML but uses a modern OAuth 2.0 flow. Supported by Keycloak, Azure AD,
Google Workspace, Okta, Auth0, and most modern IdPs.

A ready-to-use config template is at `opensearch/oidc-config-example.yml`.

### Setup

**Step 1 — Register TLSOC as an OIDC client with your IdP:**

- **Client ID:** `tlsoc` (or your choice)
- **Client Secret:** generated by the IdP
- **Redirect URI:** `https://tlsoc.example.edu:5601/auth/openid/login`
- **Logout URI:** `https://tlsoc.example.edu:5601/auth/openid/logout`

**Step 2 — Edit the OIDC config:**

```bash
cp opensearch/oidc-config-example.yml opensearch/oidc-config.yml
# Edit:
#   - openid_connect_url → your IdP's .well-known/openid-configuration URL
#   - subject_key → the OIDC claim for the username (usually "preferred_username")
#   - roles_key → the OIDC claim containing group/role info
```

**Step 3 — Apply the OpenSearch config** (same securityadmin.sh process as LDAP).

**Step 4 — Update the Dashboards config:**

Add these lines to `dashboards/opensearch_dashboards.yml`:

```yaml
opensearch_security.auth.type: "openid"
opensearch_security.openid.connect_url: "https://idp.example.edu/realms/university/.well-known/openid-configuration"
opensearch_security.openid.client_id: "tlsoc"
opensearch_security.openid.client_secret: "YOUR_CLIENT_SECRET_HERE"
opensearch_security.openid.scope: "openid profile email"
```

Regenerate and restart (same as SAML step).

**Step 5 — Map IdP groups to TLSOC roles** (same as LDAP Step 4).

---

## Role Mapping Reference

After configuring any authentication backend, map your directory groups to OpenSearch roles:

```bash
set -a; source .env; set +a

# Map "soc-analysts" group → readall (L1 analyst access)
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_security/api/rolesmapping/readall" \
  -d '{"backend_roles": ["soc-analysts", "tlsoc_l1"]}'

# Map "soc-managers" group → all_access (manager access)
docker exec -i tlsoc-opensearch curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_security/api/rolesmapping/all_access" \
  -d '{"backend_roles": ["soc-managers", "admin"]}'
```

## Reverting to Basic Auth

If SSO breaks and you need to restore password login:

1. Restore the original `config.yml` (from backup or the demo default)
2. Apply with `securityadmin.sh`
3. Revert `opensearch_security.auth.type` to `"basicauth"` in the Dashboards config
4. Restart: `docker compose restart tlsoc-dashboards`

The admin account always works with basic auth (the example configs keep `internal_auth` at order 0).
