# Contributing to Iridium

Thank you for helping. Security reports go through [SECURITY.md](SECURITY.md),
not public issues.

## Development setup

```bash
sudo apt install -y golang-go make git openssl   # Go 1.24+; OpenSSL for interop tests
git clone https://github.com/ArgonHC/iridium-ca.git && cd iridium-ca
make check        # gofmt, go vet, all tests
make build        # ./iridium
```

Run a local instance without root:

```bash
mkdir -p /tmp/ir/data && chmod 700 /tmp/ir/data
cat > /tmp/ir/iridium.toml <<'EOF'
[server]
pki_host = "localhost"
data_dir = "/tmp/ir/data"
admin_listen = "127.0.0.1:18443"
acme_listen  = "127.0.0.1:19443"
repo_listen  = "127.0.0.1:18080"
app_key_file = "/tmp/ir/app.key"
[backup]
dir = "/tmp/ir/backups"
EOF
./iridium gen-app-key --output /tmp/ir/app.key
./iridium --config /tmp/ir/iridium.toml setup
./iridium --config /tmp/ir/iridium.toml serve
```

## Guidelines

- **No new dependencies** without discussion in an issue first. Iridium
  currently uses only the Go standard library (see the dependency policy in
  `docs/architecture.md`).
- **No custom cryptographic primitives.** Use `crypto/*`. Encodings (ASN.1
  structures, JOSE) need tests against an independent implementation.
- Every security-relevant action must write an audit entry; never log
  secrets, keys, passwords, TOTP codes or EAB keys.
- Tenant scope and permissions are checked in `internal/core`, not only in
  handlers. Add a test for cross-tenant access when you add a function.
- Templates: `html/template` only, no inline scripts or styles (CSP).
- Keep `gofmt` clean and `go vet` silent; add tests with your change.
- Documentation and UI text are in English.

## Pull requests

1. Open an issue for larger changes so the design can be discussed.
2. Keep pull requests focused; describe what changed and how you tested it.
3. Update `CHANGELOG.md` and `docs/INSTALL.md` if behaviour or operations
   change.

By contributing you agree that your contributions are licensed under the
Apache License 2.0.
