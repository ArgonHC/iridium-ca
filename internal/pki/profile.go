package pki

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Profile usages.
const (
	UsageServer       = "server"
	UsageClient       = "client"
	UsageServerClient = "server-client"
)

// AppleMaxServerDays is the longest TLS server validity Apple platforms accept,
// also for private roots.
const AppleMaxServerDays = 825

// Profile is a versioned issuance policy.
type Profile struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id,omitempty"`
	Slug           string    `json:"slug"`
	Version        int       `json:"version"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Usage          string    `json:"usage"`
	KeyTypes       []string  `json:"key_types"`
	DefaultKeyType string    `json:"default_key_type"`
	DefaultDays    int       `json:"default_days"`
	MaxDays        int       `json:"max_days"`
	AllowWildcard  bool      `json:"allow_wildcard"`
	AllowIP        bool      `json:"allow_ip"`
	AllowEmail     bool      `json:"allow_email"`
	AllowURI       bool      `json:"allow_uri"`
	ForcePKCS12    bool      `json:"force_pkcs12"`
	ExtraEKUs      []string  `json:"extra_ekus,omitempty"` // IDs from ExtraEKUs
	AllowUPN       bool      `json:"allow_upn,omitempty"`
	ACME           bool      `json:"acme"`
	Builtin        bool      `json:"builtin"`
	Status         string    `json:"status"`
	Created        time.Time `json:"created"`
}

// Ref returns "slug@version".
func (p Profile) Ref() string { return fmt.Sprintf("%s@%d", p.Slug, p.Version) }

// ServerAuth reports whether the profile issues TLS server certificates.
func (p Profile) ServerAuth() bool { return p.Usage == UsageServer || p.Usage == UsageServerClient }

// EKUs returns the extended key usages known to crypto/x509.
func (p Profile) EKUs() []x509.ExtKeyUsage {
	var out []x509.ExtKeyUsage
	switch p.Usage {
	case UsageServer:
		out = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case UsageClient:
		out = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		out = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	for _, id := range p.ExtraEKUs {
		if e, ok := extraEKU(id); ok && e.oid == nil {
			out = append(out, e.std)
		}
	}
	return out
}

// OtherEKUs returns extended key usages given as OIDs (KDC, smart card
// logon, RDP, IKE).
func (p Profile) OtherEKUs() []asn1.ObjectIdentifier {
	var out []asn1.ObjectIdentifier
	for _, id := range p.ExtraEKUs {
		if e, ok := extraEKU(id); ok && e.oid != nil {
			out = append(out, e.oid)
		}
	}
	return out
}

// HasEKU reports whether an extra EKU is enabled.
func (p Profile) HasEKU(id string) bool { return slices.Contains(p.ExtraEKUs, id) }

// KeyUsage returns key usage bits suited to the subject key. RSA keys also
// get keyEncipherment (TLS RSA key exchange, S/MIME and EAP-TLS encryption).
func (p Profile) KeyUsage(pub crypto.PublicKey) x509.KeyUsage {
	ku := x509.KeyUsageDigitalSignature
	if _, isRSA := pub.(*rsa.PublicKey); isRSA && (p.ServerAuth() || p.HasEKU("emailProtection") || p.HasEKU("ipsecIKE") || p.Usage == UsageClient) {
		ku |= x509.KeyUsageKeyEncipherment
	}
	return ku
}

// Validate checks internal consistency.
func (p Profile) Validate() error {
	if p.Slug == "" || p.Name == "" {
		return errors.New("profile needs a slug and a name")
	}
	if p.Usage != UsageServer && p.Usage != UsageClient && p.Usage != UsageServerClient {
		return errors.New("profile usage must be server, client or server-client")
	}
	if len(p.KeyTypes) == 0 {
		return errors.New("profile needs at least one key type")
	}
	for _, kt := range p.KeyTypes {
		if !slices.Contains(AllKeyTypes, kt) {
			return fmt.Errorf("unknown key type %q", kt)
		}
		if kt == KeyEd25519 && p.ServerAuth() {
			return errors.New("Ed25519 is not accepted by browsers for TLS server certificates; allow it only in client profiles")
		}
	}
	for _, id := range p.ExtraEKUs {
		if _, ok := extraEKU(id); !ok {
			return fmt.Errorf("unknown extended key usage %q", id)
		}
	}
	if !slices.Contains(p.KeyTypes, p.DefaultKeyType) {
		return errors.New("default key type must be one of the allowed key types")
	}
	if p.DefaultDays < 1 || p.MaxDays < p.DefaultDays {
		return errors.New("validity: need 1 <= default days <= max days")
	}
	if p.ServerAuth() && p.MaxDays > AppleMaxServerDays {
		return fmt.Errorf("TLS server certificates may not exceed %d days (Apple platform requirement)", AppleMaxServerDays)
	}
	if p.MaxDays > 3650 {
		return errors.New("maximum validity is 3650 days")
	}
	return nil
}

// BuiltinProfiles returns the read-only default profiles.
func BuiltinProfiles() []Profile {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	srvKeys := []string{KeyECP256, KeyECP384, KeyRSA2048, KeyRSA3072, KeyRSA4096}
	mk := func(slug, name, desc, usage string, keys []string, def string, d, max int) Profile {
		return Profile{ID: "builtin:" + slug, Slug: slug, Version: 1, Name: name, Description: desc, Usage: usage,
			KeyTypes: keys, DefaultKeyType: def, DefaultDays: d, MaxDays: max, Builtin: true, Status: "active", Created: ts}
	}
	server := mk("tls-server", "TLS server", "Web servers, reverse proxies and self-hosted apps", UsageServer, srvKeys, KeyECP256, 397, 825)
	server.AllowWildcard, server.AllowIP = true, true
	sc := mk("tls-server-client", "TLS server and client", "Services that are both server and client, e.g. database replication", UsageServerClient, srvKeys, KeyECP256, 397, 825)
	sc.AllowIP = true
	client := mk("tls-client", "TLS client (mTLS)", "Client authentication, e.g. MariaDB/MySQL users or mTLS APIs", UsageClient,
		[]string{KeyECP256, KeyECP384, KeyRSA2048, KeyRSA3072, KeyRSA4096, KeyEd25519}, KeyECP256, 365, 730)
	client.AllowEmail, client.AllowURI = true, true
	p12 := mk("pkcs12-server", "TLS server with PKCS#12", "Applications that require a PKCS#12 bundle, e.g. Plex", UsageServer,
		[]string{KeyRSA2048, KeyECP256}, KeyRSA2048, 397, 825)
	p12.ForcePKCS12, p12.AllowIP = true, true
	acme := mk("acme-default", "ACME default", "Used by ACME provisioners: short-lived TLS server certificates", UsageServer, srvKeys, KeyECP256, 90, 397)
	acme.AllowWildcard, acme.AllowIP, acme.ACME = true, true, true
	rsaFirst := []string{KeyRSA2048, KeyRSA3072, KeyRSA4096, KeyECP256, KeyECP384}
	win := mk("windows-computer", "Windows computer / RDP", "Windows servers and clients: Remote Desktop, WinRM over HTTPS, IIS, 802.1X machine authentication",
		UsageServerClient, rsaFirst, KeyRSA2048, 365, 825)
	win.ExtraEKUs, win.ForcePKCS12, win.AllowIP = []string{"rdp"}, true, true
	user := mk("user", "User certificate", "People: mTLS logins, VPN and 802.1X (EAP-TLS), S/MIME e-mail signing and encryption",
		UsageClient, rsaFirst, KeyRSA2048, 365, 730)
	user.ExtraEKUs, user.AllowEmail, user.AllowUPN, user.ForcePKCS12 = []string{"emailProtection"}, true, true, true
	dc := mk("domain-controller", "Domain controller (LDAPS, Kerberos)", "Active Directory domain controllers: LDAPS and Kerberos PKINIT / smart card logon",
		UsageServerClient, rsaFirst, KeyRSA2048, 365, 825)
	dc.ExtraEKUs, dc.ForcePKCS12 = []string{"kdc", "smartcardLogon"}, true
	vpn := mk("vpn-gateway", "VPN gateway (IPsec, OpenVPN)", "IPsec/IKEv2 (strongSwan, Windows, iOS) and OpenVPN servers",
		UsageServerClient, srvKeys, KeyECP256, 397, 825)
	vpn.ExtraEKUs, vpn.AllowIP = []string{"ipsecIKE"}, true
	return []Profile{server, sc, client, p12, acme, win, user, dc, vpn}
}

// Preset is a UI shortcut for a target application.
type Preset struct {
	ID      string
	Name    string
	Profile string
	KeyType string
	Format  string
	Notes   string
	Snippet string
}

// Presets lists the application presets.
var Presets = []Preset{
	{"generic", "Generic TLS server", "tls-server", KeyECP256, "pem-zip", "PEM certificate, full chain and key.", ""},
	{"nginx", "Nginx", "tls-server", KeyECP256, "pem-zip", "Use fullchain.pem as ssl_certificate. ACME: certbot, acme.sh or nginx's native ACME module.",
		"ssl_certificate     /etc/nginx/tls/fullchain.pem;\nssl_certificate_key /etc/nginx/tls/privkey.pem;"},
	{"apache", "Apache", "tls-server", KeyECP256, "pem-zip", "ACME: mod_md or certbot.",
		"SSLCertificateFile    /etc/apache2/tls/fullchain.pem\nSSLCertificateKeyFile /etc/apache2/tls/privkey.pem"},
	{"proxmox", "Proxmox VE / PBS", "tls-server", KeyECP256, "pem-zip", "Add the node FQDN and IP as SANs. Upload under Node > System > Certificates, or use ACME with a custom directory and EAB (PVE 8.2+). The node must trust the root first.",
		"# PVE CLI alternative\npvenode cert set fullchain.pem privkey.pem --force --restart"},
	{"nextcloud", "Nextcloud", "tls-server", KeyECP256, "pem-zip", "Usually behind a reverse proxy: issue the certificate for the proxy.", ""},
	{"grafana", "Grafana", "tls-server", KeyECP256, "pem-zip", "grafana.ini [server]: protocol = https, cert_file, cert_key.",
		"[server]\nprotocol = https\ncert_file = /etc/grafana/tls/fullchain.pem\ncert_key = /etc/grafana/tls/privkey.pem"},
	{"paperless", "Paperless-ngx", "tls-server", KeyECP256, "pem-zip", "Usually behind a reverse proxy: issue the certificate for the proxy.", ""},
	{"immich", "Immich", "tls-server", KeyECP256, "pem-zip", "Usually behind a reverse proxy: issue the certificate for the proxy.", ""},
	{"qbittorrent", "qBittorrent Web UI", "tls-server", KeyECP256, "pem-zip", "Options > Web UI > Use HTTPS: certificate = fullchain.pem, key = privkey.pem.", ""},
	{"bookorbit", "BookOrbit", "tls-server", KeyECP256, "pem-zip", "Treated as a generic web app; usually behind a reverse proxy.", ""},
	{"plex", "Plex Media Server", "pkcs12-server", KeyRSA2048, "p12", "Settings > Network: custom certificate location (.p12), encryption key (the PKCS#12 password) and custom certificate domain. Many TV and streaming clients cannot add private roots.", ""},
	{"mariadb-server", "MariaDB / MySQL server", "tls-server", KeyECP256, "pem-zip", "Use ssl_ca for the CA bundle and ssl_crl for revocation.",
		"[mysqld]\nssl_cert = /etc/mysql/tls/fullchain.pem\nssl_key  = /etc/mysql/tls/privkey.pem\nssl_ca   = /etc/mysql/tls/ca-bundle.pem\nrequire_secure_transport = ON"},
	{"mariadb-client", "MariaDB / MySQL client", "tls-client", KeyECP256, "pem-zip", "Set the CN to the database user; use REQUIRE SUBJECT or REQUIRE ISSUER on the account.",
		"ALTER USER 'app'@'%' REQUIRE SUBJECT '/CN=app';"},
}

// Appliance presets: devices that only accept RSA keys in PKCS#1 form
// ("BEGIN RSA PRIVATE KEY") and are configured by uploading files.
var appliancePresets = []Preset{
	{"qnap", "QNAP NAS (QTS / QuTS hero)", "tls-server", KeyRSA2048, "pem-zip",
		"RSA 2048 with a PKCS#1 key (privkey.pem). HTTPS must be enabled and opened on the HTTPS port (default 443), not the HTTP port 8080.",
		"Control Panel > Security > SSL Certificate & Private Key > Replace Certificate > Import Certificate\n  Certificate:              cert.pem\n  Private key:              privkey.pem   (BEGIN RSA PRIVATE KEY)\n  Intermediate certificate: chain.pem     (leave empty if the file is empty)\nThen open https://<nas>:<HTTPS port>; toggle HTTPS off/on if the browser reports ERR_SSL_PROTOCOL_ERROR."},
	{"synology", "Synology DSM", "tls-server", KeyRSA2048, "pem-zip", "RSA 2048 with a PKCS#1 key.",
		"Control Panel > Security > Certificate > Add > Add a new certificate > Import certificate\n  Private key:              privkey.pem\n  Certificate:              cert.pem\n  Intermediate certificate: chain.pem (optional)\nThen Settings: assign the certificate to DSM and the services that need it."},
	{"fritzbox", "AVM FRITZ!Box", "tls-server", KeyRSA2048, "pem-zip",
		"FRITZ!Box imports one file with key and certificate: <name>-fritzbox.pem.",
		"Internet > Permit Access > FRITZ!Box Services > Certificate > Import\n  File: <name>-fritzbox.pem (private key + certificate + chain), no password\nAdd the FRITZ!Box name (e.g. fritz.box or its internal DNS name) and its IP as SANs."},
	{"unifi", "UniFi OS console (UDM, UCG, Cloud Key)", "tls-server", KeyRSA2048, "pem-zip", "RSA 2048 with a PKCS#1 key.",
		"UniFi OS: Settings > Control Plane > Console > Certificate (or Settings > System > Advanced > Certificate)\n  Certificate: fullchain.pem\n  Private key: privkey.pem"},
	{"truenas", "TrueNAS (SCALE / CORE)", "tls-server", KeyRSA2048, "pem-zip", "Paste certificate and key as text.",
		"Credentials > Certificates > Certificates > Add > Type: Import Certificate\n  Certificate: contents of fullchain.pem\n  Private key: contents of privkey.pem\nThen System > General > GUI > Settings: select the certificate."},
	{"opnsense", "OPNsense", "tls-server", KeyRSA2048, "pem-zip", "Import the Iridium root under System > Trust > Authorities first.",
		"System > Trust > Certificates > + > Method: Import an existing Certificate\n  Certificate data: contents of cert.pem\n  Private key data: contents of privkey.pem\nThen System > Settings > Administration > SSL Certificate."},
	{"pfsense", "pfSense", "tls-server", KeyRSA2048, "pem-zip", "Import the Iridium root under System > Cert. Manager > CAs first.",
		"System > Cert. Manager > Certificates > Add > Method: Import an existing Certificate\n  Certificate data: contents of cert.pem\n  Private key data: contents of privkey.pem\nThen System > Advanced > Admin Access > SSL/TLS Certificate."},
	{"homeassistant", "Home Assistant", "tls-server", KeyECP256, "pem-zip", "Copy the files to /ssl and restart Home Assistant. A reverse proxy add-on works too.",
		"# configuration.yaml\nhttp:\n  ssl_certificate: /ssl/fullchain.pem\n  ssl_key: /ssl/privkey.pem"},
	{"appliance", "Printer, switch or other appliance", "tls-server", KeyRSA2048, "pem-zip",
		"RSA 2048, PKCS#1 key and a combined PEM. If the device asks for a PKCS#12 file, choose the legacy PKCS#12 format instead.",
		"Typical uploads:\n  certificate + key separately: cert.pem + privkey.pem (chain.pem if asked)\n  one PEM file:                 <name>-combined.pem\n  PKCS#12 / PFX:                choose 'PKCS#12 legacy' as format"},
}

// PresetKeyFormat returns how a preset's private key is written:
// "pkcs1" (traditional RSA key) or "" (PKCS#8).
func PresetKeyFormat(id string) string {
	for _, p := range appliancePresets {
		if p.ID == id && p.KeyType == KeyRSA2048 {
			return "pkcs1"
		}
	}
	return ""
}

func init() { Presets = append(Presets, appliancePresets...) }

// PresetByID finds a preset.
func PresetByID(id string) (Preset, bool) {
	for _, p := range Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}
