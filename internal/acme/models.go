package acme

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

const (
	tProv  = "acme_prov"
	tAcct  = "acme_acct"
	tEAB   = "acme_eab"
	tOrder = "acme_order"
	tAuthz = "acme_authz"
	tChal  = "acme_chal"
)

// Provisioner binds an issuing CA, a profile and an enrolment policy to one
// ACME directory.
type Provisioner struct {
	ID             string   `json:"id"`
	TenantID       string   `json:"tenant_id"`
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	CAID           string   `json:"ca_id"`
	ProfileID      string   `json:"profile_id"`
	RequireEAB     bool     `json:"require_eab"`
	Challenges     []string `json:"challenges"`
	AllowedDomains []string `json:"allowed_domains"`
	AllowIP        bool     `json:"allow_ip"`
	SourceCIDRs    []string `json:"source_cidrs"`
	ValidityDays   int      `json:"validity_days"`
	// SubjectFromTenant adds the tenant's default O/OU/L/ST/C to certificates.
	SubjectFromTenant bool      `json:"subject_from_tenant,omitempty"`
	Enabled           bool      `json:"enabled"`
	Created           time.Time `json:"created"`
}

// Account is an ACME account.
type Account struct {
	ID         string          `json:"id"`
	TenantID   string          `json:"tenant_id"`
	ProvID     string          `json:"prov_id"`
	Thumbprint string          `json:"thumbprint"`
	JWK        json.RawMessage `json:"jwk"`
	Contact    []string        `json:"contact"`
	Status     string          `json:"status"`
	EABKeyID   string          `json:"eab_key_id,omitempty"`
	Created    time.Time       `json:"created"`
}

// EABKey is an External Account Binding credential.
type EABKey struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	ProvID       string    `json:"prov_id"`
	Label        string    `json:"label"`
	KeyEnc       []byte    `json:"key_enc"`
	BoundAccount string    `json:"bound_account,omitempty"`
	Expires      time.Time `json:"expires"`
	CreatedBy    string    `json:"created_by"`
	Created      time.Time `json:"created"`
}

// Identifier is an ACME identifier.
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Problem is an RFC 7807 error document.
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status,omitempty"`
}

func (p *Problem) Error() string { return p.Detail }

func problem(kind, detail string, status int) *Problem {
	return &Problem{Type: "urn:ietf:params:acme:error:" + kind, Detail: detail, Status: status}
}

// Order is an ACME order.
type Order struct {
	ID          string       `json:"id"`
	TenantID    string       `json:"tenant_id"`
	ProvID      string       `json:"prov_id"`
	AccountID   string       `json:"account_id"`
	Status      string       `json:"status"`
	Identifiers []Identifier `json:"identifiers"`
	AuthzIDs    []string     `json:"authz_ids"`
	Expires     time.Time    `json:"expires"`
	Error       *Problem     `json:"error,omitempty"`
	CertID      string       `json:"cert_id,omitempty"`
	Created     time.Time    `json:"created"`
	Replaces    string       `json:"replaces,omitempty"`
}

// Authz is an ACME authorization.
type Authz struct {
	ID         string     `json:"id"`
	TenantID   string     `json:"tenant_id"`
	ProvID     string     `json:"prov_id"`
	AccountID  string     `json:"account_id"`
	Identifier Identifier `json:"identifier"`
	Wildcard   bool       `json:"wildcard"`
	Status     string     `json:"status"`
	Expires    time.Time  `json:"expires"`
	ChalIDs    []string   `json:"chal_ids"`
}

// Challenge is an ACME challenge.
type Challenge struct {
	ID        string    `json:"id"`
	AuthzID   string    `json:"authz_id"`
	Type      string    `json:"type"`
	Token     string    `json:"token"`
	Status    string    `json:"status"`
	Validated time.Time `json:"validated"`
	Error     *Problem  `json:"error,omitempty"`
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newID() string { return randToken(12) }

// Service holds the ACME data API used by the admin UI and the server.
type Service struct {
	Core *core.Core
	Base string // e.g. https://pki.example.internal:9443
}

// DirectoryURL returns a provisioner's directory URL.
func (s *Service) DirectoryURL(p Provisioner) string {
	t, _ := s.Core.Tenant(p.TenantID)
	return fmt.Sprintf("%s/acme/%s/%s/directory", s.Base, t.Slug, p.Slug)
}

// Provisioners lists the tenant's provisioners.
func (s *Service) Provisioners(tenantID string) []Provisioner {
	var out []Provisioner
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Provisioner](tx, tProv, func(p *Provisioner) bool { return p.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Provisioner loads one provisioner.
func (s *Service) Provisioner(id string) (Provisioner, bool) {
	var p Provisioner
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tProv, id, &p); return nil })
	return p, ok
}

// ProvisionerInput creates a provisioner.
type ProvisionerInput struct {
	TenantID          string
	Name              string
	Slug              string
	CAID              string
	ProfileID         string
	RequireEAB        bool
	DNS01             bool
	AllowIP           bool
	AllowedDomains    []string
	SourceCIDRs       []string
	ValidityDays      int
	SubjectFromTenant bool
}

// CreateProvisioner validates and stores a provisioner.
func (s *Service) CreateProvisioner(a core.Actor, in ProvisionerInput) (Provisioner, error) {
	if !s.Core.Can(a, core.PermPolicy, in.TenantID) {
		return Provisioner{}, core.ErrForbidden
	}
	in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	if len(in.Slug) < 2 || strings.Trim(in.Slug, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return Provisioner{}, errors.New("slug: use lower-case letters, digits and '-'")
	}
	for _, p := range s.Provisioners(in.TenantID) {
		if p.Slug == in.Slug {
			return Provisioner{}, errors.New("a provisioner with this slug exists")
		}
	}
	ca, err := s.Core.CA(in.CAID)
	if err != nil || ca.TenantID != in.TenantID || ca.Status != core.StatusActive {
		return Provisioner{}, errors.New("choose an active issuing CA of this tenant")
	}
	if in.ProfileID == "" {
		in.ProfileID = "builtin:acme-default"
	}
	prof, err := s.Core.Profile(in.TenantID, in.ProfileID)
	if err != nil {
		return Provisioner{}, err
	}
	if !prof.ServerAuth() {
		return Provisioner{}, errors.New("ACME needs a TLS server profile")
	}
	if in.ValidityDays <= 0 {
		in.ValidityDays = prof.DefaultDays
	}
	if in.ValidityDays > prof.MaxDays {
		return Provisioner{}, fmt.Errorf("validity exceeds the profile maximum of %d days", prof.MaxDays)
	}
	var doms []string
	for _, d := range in.AllowedDomains {
		n, err := pki.NormalizeDNSName(d)
		if err != nil {
			return Provisioner{}, err
		}
		doms = append(doms, n)
	}
	for _, c := range in.SourceCIDRs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return Provisioner{}, fmt.Errorf("invalid CIDR %q", c)
		}
	}
	ch := []string{"http-01"}
	if in.DNS01 {
		ch = append(ch, "dns-01")
	}
	p := Provisioner{ID: newID(), TenantID: in.TenantID, Slug: in.Slug, Name: strings.TrimSpace(in.Name), CAID: in.CAID, ProfileID: prof.ID,
		RequireEAB: in.RequireEAB, Challenges: ch, AllowedDomains: doms, AllowIP: in.AllowIP, SourceCIDRs: in.SourceCIDRs,
		ValidityDays: in.ValidityDays, SubjectFromTenant: in.SubjectFromTenant, Enabled: true, Created: time.Now().UTC()}
	if p.Name == "" {
		p.Name = p.Slug
	}
	err = s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tProv, p.ID, p) })
	if err == nil {
		s.Core.Audit(a, "acme.provisioner.create", "acme_provisioner", p.ID, "success", map[string]any{"tenant": p.TenantID, "slug": p.Slug,
			"require_eab": p.RequireEAB, "challenges": p.Challenges, "ca": ca.Name})
	}
	return p, err
}

// SetEnabled enables or disables a provisioner.
func (s *Service) SetEnabled(a core.Actor, id string, enabled bool) error {
	p, ok := s.Provisioner(id)
	if !ok {
		return core.ErrNotFound
	}
	if !s.Core.Can(a, core.PermPolicy, p.TenantID) {
		return core.ErrForbidden
	}
	p.Enabled = enabled
	err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tProv, p.ID, p) })
	s.Core.Audit(a, "acme.provisioner.enabled", "acme_provisioner", p.ID, "success", map[string]any{"tenant": p.TenantID, "enabled": enabled})
	return err
}

// CreateEAB creates an EAB credential and returns the key id and the
// base64url HMAC key (shown once).
func (s *Service) CreateEAB(a core.Actor, provID, label string, days int) (string, string, error) {
	p, ok := s.Provisioner(provID)
	if !ok {
		return "", "", core.ErrNotFound
	}
	if !s.Core.Can(a, core.PermPolicy, p.TenantID) {
		return "", "", core.ErrForbidden
	}
	key := make([]byte, 32)
	rand.Read(key)
	kid := "kid-" + randToken(12)
	enc, err := s.Core.AppSecret(key, "eab|"+kid)
	if err != nil {
		return "", "", err
	}
	e := EABKey{ID: kid, TenantID: p.TenantID, ProvID: p.ID, Label: strings.TrimSpace(label), KeyEnc: enc, CreatedBy: a.Name, Created: time.Now().UTC()}
	if days > 0 {
		e.Expires = time.Now().AddDate(0, 0, days).UTC()
	}
	if err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tEAB, e.ID, e) }); err != nil {
		return "", "", err
	}
	s.Core.Audit(a, "acme.eab.create", "acme_eab", kid, "success", map[string]any{"tenant": p.TenantID, "provisioner": p.Slug, "label": e.Label})
	return kid, base64.RawURLEncoding.EncodeToString(key), nil
}

// DeleteEAB removes an EAB key (bound accounts stay valid).
func (s *Service) DeleteEAB(a core.Actor, kid string) error {
	var e EABKey
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tEAB, kid, &e); return nil })
	if !ok {
		return core.ErrNotFound
	}
	if !s.Core.Can(a, core.PermPolicy, e.TenantID) {
		return core.ErrForbidden
	}
	err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Delete(tEAB, kid) })
	s.Core.Audit(a, "acme.eab.delete", "acme_eab", kid, "success", map[string]any{"tenant": e.TenantID})
	return err
}

// EABKeys lists EAB keys of a provisioner.
func (s *Service) EABKeys(provID string) []EABKey {
	var out []EABKey
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[EABKey](tx, tEAB, func(e *EABKey) bool { return e.ProvID == provID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Accounts lists accounts of a provisioner.
func (s *Service) Accounts(provID string) []Account {
	var out []Account
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Account](tx, tAcct, func(a *Account) bool { return a.ProvID == provID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// DeactivateAccount disables an account from the admin UI.
func (s *Service) DeactivateAccount(a core.Actor, id string) error {
	return s.Core.DB.Update(func(tx *store.Tx) error {
		var acc Account
		if ok, _ := tx.Get(tAcct, id, &acc); !ok {
			return core.ErrNotFound
		}
		if !s.Core.Can(a, core.PermPolicy, acc.TenantID) {
			return core.ErrForbidden
		}
		acc.Status = "deactivated"
		return tx.Put(tAcct, id, acc)
	})
}

// GC removes expired pending orders, authorizations and challenges.
func (s *Service) GC() {
	now := time.Now()
	s.Core.DB.Update(func(tx *store.Tx) error {
		orders, _ := store.All[Order](tx, tOrder, func(o *Order) bool {
			return o.Status != "valid" && now.Sub(o.Expires) > 24*time.Hour
		})
		for _, o := range orders {
			tx.Delete(tOrder, o.ID)
		}
		authz, _ := store.All[Authz](tx, tAuthz, func(a *Authz) bool { return now.Sub(a.Expires) > 7*24*time.Hour })
		for _, a := range authz {
			for _, c := range a.ChalIDs {
				tx.Delete(tChal, c)
			}
			tx.Delete(tAuthz, a.ID)
		}
		return nil
	})
}
