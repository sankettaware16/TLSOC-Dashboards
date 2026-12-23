# TLSOC Authentication Guide

## Default: Basic Authentication

Out of the box, TLSOC uses OpenSearch's internal user database with basic (username/password)
authentication. The admin account is created at install time.

## Adding Users

Use the OpenSearch security REST API or the security plugin's internal configuration:

```bash
# Add a user via the API
docker exec -i tlsoc-opensearch curl -sk -u admin:$OPENSEARCH_ADMIN_PASSWORD \
  -H 'Content-Type: application/json' \
  -X PUT "https://localhost:9200/_plugins/_security/api/internalusers/analyst1" \
  -d '{"password":"SecurePass#2026!", "backend_roles":["readall"]}'
```

## LDAP / Active Directory

OpenSearch supports LDAP/AD authentication engine-side (D-016). Configure it in the OpenSearch
security config, NOT in the Dashboards config.

### Steps

1. Mount your LDAP config into the OpenSearch container. Create `opensearch/ldap-config.yml`:
```yaml
config:
  dynamic:
    authc:
      ldap:
        http_enabled: true
        transport_enabled: true
        order: 1
        http_authenticator:
          type: basic
          challenge: true
        authentication_backend:
          type: ldap
          config:
            hosts:
              - "ldaps://ldap.example.edu:636"
            bind_dn: "cn=readonly,dc=example,dc=edu"
            password: "${LDAP_BIND_PASSWORD}"
            userbase: "ou=people,dc=example,dc=edu"
            usersearch: "(uid={0})"
            enable_ssl: true
            pemtrustedcas_filepath: "/usr/share/opensearch/config/ldap-ca.pem"
    authz:
      ldap:
        http_enabled: true
        transport_enabled: true
        authorization_backend:
          type: ldap
          config:
            hosts:
              - "ldaps://ldap.example.edu:636"
            bind_dn: "cn=readonly,dc=example,dc=edu"
            password: "${LDAP_BIND_PASSWORD}"
            userbase: "ou=people,dc=example,dc=edu"
            usersearch: "(uid={0})"
            rolebase: "ou=groups,dc=example,dc=edu"
            rolesearch: "(member={0})"
            rolename: "cn"
            enable_ssl: true
```

2. Run `securityadmin.sh` inside the container to apply the config
3. Map LDAP groups to OpenSearch roles (e.g., `soc-analysts` → `readall`)

### SAML / OIDC

OpenSearch also supports SAML 2.0 and OpenID Connect. Configuration follows the same pattern:
engine-side security config. Refer to the
[OpenSearch Security documentation](https://opensearch.org/docs/latest/security/authentication-backends/).

For SAML, the Dashboards config needs:
```yaml
opensearch_security.auth.type: "saml"
server.xsrf.allowlist: ["/_opendistro/_security/saml/acs"]
```

For OIDC:
```yaml
opensearch_security.auth.type: "openid"
opensearch_security.openid.connect_url: "https://idp.example.edu/.well-known/openid-configuration"
opensearch_security.openid.client_id: "tlsoc"
opensearch_security.openid.client_secret: "${OIDC_CLIENT_SECRET}"
```
