package core

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/sshca"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

const (
	tSSHCAs   = "ssh_cas"
	tSSHCerts = "ssh_certs"
)

// SSHCA is an OpenSSH certificate authority of a tenant. Host and user
// certificates use separate CAs, as OpenSSH recommends.
type SSHCA struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // host, user
	KeyID     string    `json:"key_id"`
	PublicKey string    `json:"public_key"` // authorized_keys line
	Status    string    `json:"status"`     // active, retired
	Created   time.Time `json:"created"`
}

// SSHCert is a signed OpenSSH certificate.
type SSHCert struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	CAID        string    `json:"ca_id"`
	Kind        string    `json:"kind"`
	Serial      uint64    `json:"serial"`
	KeyID       string    `json:"key_id"`
	Principals  []string  `json:"principals"`
	ValidAfter  time.Time `json:"valid_after"`
	ValidBefore time.Time `json:"valid_before"`
	KeyType     string    `json:"key_type"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"public_key"`
	Certificate string    `json:"certificate"`
	Options     []string  `json:"options,omitempty"`
	Extensions  []string  `json:"extensions,omitempty"`
	Status      string    `json:"status"` // active, revoked
	RevokedAt   time.Time `json:"revoked_at"`
	RequestedBy string    `json:"requested_by"`
	Created     time.Time `json:"created"`
}

// DisplayStatus adds "expired".
func (c SSHCert) DisplayStatus(now time.Time) string {
	if c.Status == "revoked" {
		return "revoked"
	}
	if now.After(c.ValidBefore) {
		return "expired"
	}
	return "active"
}

// SSHCAs lists the SSH CAs of a tenant.
func (c *Core) SSHCAs(tenantID string) []SSHCA {
	var out []SSHCA
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[SSHCA](tx, tSSHCAs, func(x *SSHCA) bool { return x.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// SSHCAByID returns one SSH CA.
func (c *Core) SSHCAByID(id string) (SSHCA, error) {
	var x SSHCA
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tSSHCAs, id, &x); return nil })
	if !ok {
		return x, ErrNotFound
	}
	return x, nil
}

// CreateSSHCA creates an Ed25519 SSH CA for host or user certificates.
func (c *Core) CreateSSHCA(a Actor, tenantID, name, kind string) (SSHCA, error) {
	if err := c.require(a, PermCAs, tenantID); err != nil {
		return SSHCA{}, err
	}
	if kind != "host" && kind != "user" {
		return SSHCA{}, errors.New("kind must be host or user")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "SSH " + kind + " CA"
	}
	key, signer, err := c.newCAKey(tenantID, pki.KeyEd25519, BackendSoftware, "")
	if err != nil {
		return SSHCA{}, err
	}
	t, _ := c.Tenant(tenantID)
	pub, err := sshca.MarshalPublicKey(signer.Public(), "iridium-"+t.Slug+"-"+kind+"-ca")
	if err != nil {
		return SSHCA{}, err
	}
	ca := SSHCA{ID: newID(), TenantID: tenantID, Name: name, Kind: kind, KeyID: key.ID, PublicKey: pub.Line(), Status: StatusActive, Created: c.Now().UTC()}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tCAKeys, key.ID, key); err != nil {
			return err
		}
		if err := tx.Put(tSSHCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ssh_ca.create", "ssh_ca", ca.ID, "success", map[string]any{"tenant": tenantID, "kind": kind, "name": name,
			"fingerprint": pub.Fingerprint()})
	})
	return ca, err
}

// SSHSignInput describes an SSH certificate request.
type SSHSignInput struct {
	TenantID      string
	CAID          string
	PublicKey     string
	KeyID         string
	Principals    []string
	Days          int
	Hours         int
	ForceCommand  string
	SourceAddress string
	Extensions    []string // user certificates; nil = OpenSSH defaults
}

var principalRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,255}$`)

// SignSSH signs a public key with an SSH CA.
func (c *Core) SignSSH(a Actor, in SSHSignInput) (SSHCert, error) {
	if err := c.require(a, PermIssue, in.TenantID); err != nil {
		return SSHCert{}, err
	}
	ca, err := c.SSHCAByID(in.CAID)
	if err != nil || ca.TenantID != in.TenantID {
		return SSHCert{}, errors.New("SSH CA not found in this tenant")
	}
	if ca.Status != StatusActive {
		return SSHCert{}, errors.New("this SSH CA is retired")
	}
	t, err := c.Tenant(in.TenantID)
	if err != nil {
		return SSHCert{}, err
	}
	pub, err := sshca.ParsePublicKey(in.PublicKey)
	if err != nil {
		return SSHCert{}, err
	}
	var principals []string
	seen := map[string]bool{}
	for _, p := range in.Principals {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if !principalRe.MatchString(p) {
			return SSHCert{}, fmt.Errorf("invalid principal %q", p)
		}
		seen[p] = true
		principals = append(principals, p)
	}
	if len(principals) == 0 {
		return SSHCert{}, errors.New("enter at least one principal (host names for host certificates, user names for user certificates)")
	}
	np := t.NamePolicy()
	maxDays, defDays := 365, 30
	req := sshca.Request{Key: pub, KeyID: strings.TrimSpace(in.KeyID), Principals: principals}
	if ca.Kind == "host" {
		req.Type, maxDays, defDays = sshca.HostCert, 825, 365
		for _, p := range principals {
			ip := net.ParseIP(p)
			switch {
			case np.Empty():
			case ip != nil:
				if !pki.IPAllowed(ip, np.AllowedIPRanges) {
					return SSHCert{}, fmt.Errorf("%s is outside this tenant's allowed IP ranges", p)
				}
			case strings.Contains(p, "."):
				if !pki.DomainAllowed(strings.ToLower(p), np.AllowedDomains) {
					return SSHCert{}, fmt.Errorf("%s is outside this tenant's allowed domains", p)
				}
			}
		}
		if in.ForceCommand != "" || in.SourceAddress != "" {
			return SSHCert{}, errors.New("force-command and source-address apply to user certificates only")
		}
	} else {
		req.Type = sshca.UserCert
		req.Extensions = in.Extensions
		if req.Extensions == nil {
			req.Extensions = sshca.DefaultUserExtensions
		}
		for _, e := range req.Extensions {
			if !strings.HasPrefix(e, "permit-") && !strings.Contains(e, "@") {
				return SSHCert{}, fmt.Errorf("unknown extension %q", e)
			}
		}
		req.CriticalOptions = map[string]string{}
		if fc := strings.TrimSpace(in.ForceCommand); fc != "" {
			req.CriticalOptions["force-command"] = fc
		}
		if sa := strings.TrimSpace(in.SourceAddress); sa != "" {
			for _, part := range strings.Split(sa, ",") {
				if _, _, err := net.ParseCIDR(strings.TrimSpace(part)); err != nil && net.ParseIP(strings.TrimSpace(part)) == nil {
					return SSHCert{}, fmt.Errorf("source-address: %q is not an address or CIDR", part)
				}
			}
			req.CriticalOptions["source-address"] = strings.ReplaceAll(sa, " ", "")
		}
	}
	validity := time.Duration(in.Days)*24*time.Hour + time.Duration(in.Hours)*time.Hour
	if validity <= 0 {
		validity = time.Duration(defDays) * 24 * time.Hour
	}
	if validity > time.Duration(maxDays)*24*time.Hour {
		return SSHCert{}, fmt.Errorf("%s certificates may be valid for at most %d days", ca.Kind, maxDays)
	}
	// The key ID ends up in sshd logs, the certificate line and the revoked-keys file.
	if len(req.KeyID) > 128 || strings.IndexFunc(req.KeyID, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return SSHCert{}, errors.New("key ID: at most 128 characters, no line breaks or control characters")
	}
	if req.KeyID == "" {
		req.KeyID = principals[0]
	}
	now := c.Now().UTC().Truncate(time.Second)
	req.ValidAfter, req.ValidBefore = now.Add(-5*time.Minute), now.Add(validity)
	signer, err := c.Signer(CA{ID: ca.ID, Name: ca.Name, KeyID: ca.KeyID}, "")
	if err != nil {
		return SSHCert{}, err
	}
	cert, err := sshca.Sign(req, signer)
	if err != nil {
		return SSHCert{}, err
	}
	rec := SSHCert{ID: newID(), TenantID: in.TenantID, CAID: ca.ID, Kind: ca.Kind, Serial: cert.Serial, KeyID: req.KeyID, Principals: principals,
		ValidAfter: req.ValidAfter, ValidBefore: req.ValidBefore, KeyType: pub.Type, Fingerprint: pub.Fingerprint(),
		PublicKey: strings.TrimSpace(pub.Type + " " + strings.Fields(pub.Line())[1]), Certificate: cert.Line(req.KeyID),
		Extensions: req.Extensions, Status: CertActive, RequestedBy: a.Name, Created: now}
	for k, v := range req.CriticalOptions {
		rec.Options = append(rec.Options, k+"="+v)
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tSSHCerts, rec.ID, rec); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ssh_cert.sign", "ssh_cert", rec.ID, "success", map[string]any{"tenant": in.TenantID, "kind": ca.Kind,
			"key_id": rec.KeyID, "principals": principals, "fingerprint": rec.Fingerprint, "valid_before": rec.ValidBefore, "serial": rec.Serial})
	})
	return rec, err
}

// SSHCerts lists SSH certificates of a tenant, newest first.
func (c *Core) SSHCerts(a Actor, tenantID string) ([]SSHCert, error) {
	if err := c.require(a, PermView, tenantID); err != nil {
		return nil, err
	}
	var out []SSHCert
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[SSHCert](tx, tSSHCerts, func(x *SSHCert) bool { return x.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// SSHCert returns one certificate.
func (c *Core) SSHCert(a Actor, id string) (SSHCert, error) {
	var x SSHCert
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tSSHCerts, id, &x); return nil })
	if !ok {
		return x, ErrNotFound
	}
	if err := c.require(a, PermView, x.TenantID); err != nil {
		return x, err
	}
	return x, nil
}

// RevokeSSH revokes an SSH certificate: its public key is added to the
// tenant's revoked-keys list, which sshd reads via RevokedKeys.
func (c *Core) RevokeSSH(a Actor, id string) error {
	x, err := c.SSHCert(a, id)
	if err != nil {
		return err
	}
	if err := c.require(a, PermRevoke, x.TenantID); err != nil {
		return err
	}
	return c.DB.Update(func(tx *store.Tx) error {
		var cur SSHCert
		if ok, _ := tx.Get(tSSHCerts, id, &cur); !ok {
			return ErrNotFound
		}
		if cur.Status == "revoked" {
			return nil
		}
		cur.Status, cur.RevokedAt = "revoked", c.Now().UTC()
		if err := tx.Put(tSSHCerts, id, cur); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ssh_cert.revoke", "ssh_cert", id, "success", map[string]any{"tenant": cur.TenantID, "key_id": cur.KeyID, "fingerprint": cur.Fingerprint})
	})
}

// SSHRevokedKeys returns the public keys of revoked, not yet expired
// certificates of a tenant (one per line, for sshd's RevokedKeys).
func (c *Core) SSHRevokedKeys(tenantID string) string {
	var b strings.Builder
	b.WriteString("# Iridium revoked SSH keys - use as sshd RevokedKeys file\n")
	now := c.Now()
	seen := map[string]bool{}
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[SSHCert](tx, tSSHCerts, func(x *SSHCert) bool {
			return x.TenantID == tenantID && x.Status == "revoked" && x.ValidBefore.After(now)
		})
		for _, x := range list {
			if !seen[x.PublicKey] {
				seen[x.PublicKey] = true
				b.WriteString(x.PublicKey + " " + x.KeyID + "\n")
			}
		}
		return nil
	})
	return b.String()
}
