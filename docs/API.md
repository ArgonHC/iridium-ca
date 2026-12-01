# Iridium REST API

The API lives under `https://<pki_host>:8443/api/v1` on the admin listener.
It is meant for scripts, Ansible and monitoring; everything it can do is also
possible in the web UI.

## Authentication

Create a token in the web UI under **Account › API tokens** (shown once), or
on the server with the service stopped:

```bash
sudo systemctl stop iridium
sudo iridium token create --user admin --name ansible --days 365
sudo systemctl start iridium
```

Send it as a bearer token:

```bash
export IRIDIUM=https://pki.example.internal:8443
export TOKEN=irt_...
curl -H "Authorization: Bearer $TOKEN" "$IRIDIUM/api/v1/health"
```

A token acts **as its user**: same role, same tenant, same permissions, and
every action is written to the audit log as `user (token NAME)`. Revoke
tokens under **Account › API tokens**. Super admins select a tenant with
`?tenant=<slug>` (default: `system`).

The client must trust the Iridium root (see INSTALL.md section 6); use
`--cacert root.pem` with curl otherwise.

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | version, sealed state, your user and tenant |
| GET | `/api/v1/certs` | list; query: `q`, `status` (active, expiring, expired, revoked), `ca`, `profile`, `sort` (cn, expiry, issued, `-` for descending), `offset`, `limit` (≤ 1000) |
| POST | `/api/v1/certs` | issue (see below) |
| GET | `/api/v1/certs/{id}` | details incl. `certificate_pem` and `chain_pem` |
| GET | `/api/v1/certs/{id}/fullchain.pem` | leaf + intermediates as PEM |
| POST | `/api/v1/certs/{id}/revoke` | body `{"reason": 4}` (RFC 5280 code, default 0) |
| POST | `/api/v1/certs/{id}/renew` | CSR-based: re-signs the same key and returns the new certificate; ACME certificates: asks the client to renew via ARI (202) |
| GET | `/api/v1/cas` | CAs of the tenant with CRL and AIA URLs |
| GET | `/api/v1/cas/{id}/chain.pem` | CA chain up to the root |
| GET | `/api/v1/profiles` | profiles usable in the tenant |
| GET | `/api/v1/acme/directories` | ACME directories (tenant admins) |
| POST | `/api/v1/acme/directories` | create a directory |
| POST | `/api/v1/acme/directories/{slug}/eab` | create an EAB key (shown once) |
| GET | `/api/v1/endpoints` | monitored endpoints and their status |
| GET | `/api/v1/ssh/cas` | SSH CAs of the tenant (host and user) with public keys |
| GET | `/api/v1/ssh/certs` | SSH certificates |
| POST | `/api/v1/ssh/sign` | sign an SSH public key (see below) |
| POST | `/api/v1/ssh/certs/{id}/revoke` | revoke an SSH certificate (adds the key to `revoked_keys`) |
| GET | `/metrics` | Prometheus metrics (same token) |

Errors are JSON: `{"error": "..."}` with status 400 (invalid input), 401
(token), 403 (permission), 404, 429 (rate limit) or 503 (sealed).

### Issue a certificate from a CSR

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout app.key -out app.csr -subj "/CN=app.example.internal"
jq -n --rawfile csr app.csr '{csr: $csr, names: ["app.example.internal"], profile: "builtin:tls-server", days: 90}' |
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/certs" -d @- > issued.json
jq -r '.certificate_pem, .chain_pem' issued.json > fullchain.pem
```

Body fields: `csr` (PEM), `names` (DNS names and IPs; default: the CSR's
names), `common_name`, `profile` (ID like `builtin:tls-server` or a slug),
`ca` (CA ID; default: the tenant's first issuing CA), `days`, `subject`.

`names` also accepts `email:` and — in profiles that allow it, such as
`builtin:user` — `upn:` entries (`"upn:jane@corp.example.com"`).

`subject` sets the organisation fields; without it the CSR's subject fields
are used, then the tenant defaults:

```json
"subject": {"organization": "Example Corp", "org_unit": "IT", "locality": "Munich",
            "province": "Bavaria", "country": "DE"}
```

### Server-side key generation

Omit `csr` and set `key_type` (`ecdsa-p256`, `ecdsa-p384`, `rsa-2048`,
`rsa-3072`, `rsa-4096`, `ed25519`). The response contains `private_key_pem`
**once**; Iridium does not keep it. Requires the *keygen* permission.

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/certs" \
  -d '{"names":["printer.example.internal"],"key_type":"rsa-2048","days":365}' > printer.json
```

### ACME directory and EAB key for a new host

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/acme/directories" \
  -d '{"name":"Servers","slug":"servers","validity_days":90,"allowed_domains":["example.internal"]}'
curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/acme/directories/servers/eab" \
  -d '{"label":"web01"}'
# -> {"directory": "...", "eab_kid": "kid-...", "eab_hmac_key": "..."}
```

### SSH certificates

```bash
# host certificate, signed by the tenant's first active host CA ("host"), default 365 days
jq -n --arg k "$(cat /etc/ssh/ssh_host_ed25519_key.pub)" --arg h "$(hostname -f)" \
  '{ca: "host", public_key: $k, principals: [$h]}' |
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/ssh/sign" -d @- |
  jq -r .certificate > ssh_host_ed25519_key-cert.pub

# user certificate for 8 hours, only from the admin network
jq -n --arg k "$(cat ~/.ssh/id_ed25519.pub)" \
  '{ca: "user", public_key: $k, principals: ["alice"], hours: 8, source_address: "10.10.0.0/16"}' |
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST "$IRIDIUM/api/v1/ssh/sign" -d @- |
  jq -r .certificate > ~/.ssh/id_ed25519-cert.pub
```

Body fields: `ca` (SSH CA ID, or `host` / `user` for the tenant's first
active CA of that kind), `public_key` (OpenSSH format: Ed25519, ECDSA or RSA
≥ 2048 bits), `principals` (host names / login names), `key_id` (default:
first principal), `days`, `hours`, and for user certificates
`force_command`, `source_address` and `extensions` (default:
`permit-X11-forwarding`, `permit-agent-forwarding`,
`permit-port-forwarding`, `permit-pty`, `permit-user-rc`; `[]` for none).
Host principals must lie within the tenant's allowed domains. Validity:
hosts 365 days by default (max 825), users 30 days (max 365).

The response (201) contains `certificate` (one line for the `-cert.pub`
file), `serial`, `valid_after`, `valid_before`, `fingerprint` and `id`.
Requires the *issue* permission (operator role).

Public files for servers and clients (no token, served by the repository on
port 80): `/ssh/<tenant>/user-ca.pub`, `/ssh/<tenant>/host-ca.pub`,
`/ssh/<tenant>/known_hosts`, `/ssh/<tenant>/revoked_keys`.

## Ansible

```yaml
- name: Issue a certificate from Iridium
  hosts: web
  vars:
    iridium: https://pki.example.internal:8443
    iridium_token: "{{ lookup('env', 'IRIDIUM_TOKEN') }}"
  tasks:
    - name: Create key and CSR
      community.crypto.openssl_privatekey:
        path: /etc/ssl/private/app.key
        type: ECC
        curve: secp256r1
    - community.crypto.openssl_csr_pipe:
        privatekey_path: /etc/ssl/private/app.key
        subject_alt_name: ["DNS:{{ inventory_hostname }}"]
      register: csr
    - name: Ask Iridium
      ansible.builtin.uri:
        url: "{{ iridium }}/api/v1/certs"
        method: POST
        headers: {Authorization: "Bearer {{ iridium_token }}"}
        body_format: json
        body: {csr: "{{ csr.csr }}", names: ["{{ inventory_hostname }}"], days: 90}
        status_code: 201
        ca_path: /usr/local/share/ca-certificates/iridium-root.crt
      register: issued
      delegate_to: localhost
    - name: Install the certificate
      ansible.builtin.copy:
        dest: /etc/ssl/certs/app-fullchain.pem
        content: "{{ issued.json.certificate_pem }}{{ issued.json.chain_pem }}"
      notify: reload nginx
```

## Prometheus

```yaml
scrape_configs:
  - job_name: iridium
    scheme: https
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/iridium.token
    tls_config:
      ca_file: /etc/prometheus/iridium-root.pem
    static_configs:
      - targets: ["pki.example.internal:8443"]
```

Metrics: `iridium_up`, `iridium_sealed`, `iridium_build_info`,
`iridium_certificates{tenant,status}`,
`iridium_certificate_expiry_seconds{tenant,cn,serial,source}`,
`iridium_ca_expiry_seconds`, `iridium_crl_next_update_seconds`,
`iridium_endpoint_ok{tenant,endpoint,status}`, and for super admins
`iridium_backup_last_timestamp_seconds`,
`iridium_backup_remote_last_success_timestamp_seconds`,
`iridium_audit_entries`, `iridium_update_available{latest}` (after the first
update check), `iridium_host_check_findings{status}` and
`iridium_host_check_timestamp_seconds`.

Example alert:

```yaml
- alert: IridiumCertificateExpiring
  expr: iridium_certificate_expiry_seconds < 7 * 86400
  labels: {severity: warning}
  annotations:
    summary: "{{ $labels.cn }} expires in less than 7 days"
- alert: IridiumHostCheckFailures
  expr: iridium_host_check_findings{status="fail"} > 0
  labels: {severity: warning}
  annotations:
    summary: "The Iridium host security check reports problems"
```
