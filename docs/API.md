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
`ca` (CA ID; default: the tenant's first issuing CA), `days`.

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
`iridium_audit_entries`.

Example alert:

```yaml
- alert: IridiumCertificateExpiring
  expr: iridium_certificate_expiry_seconds < 7 * 86400
  labels: {severity: warning}
  annotations:
    summary: "{{ $labels.cn }} expires in less than 7 days"
```
