// Package core implements Iridium's domain services: tenants, users, CAs,
// certificates, revocation, CRLs, audit log, settings and backups. It is the
// only package that writes to the store.
package core

import (
	"crypto/x509"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

// Store tables.
const (
	tMeta       = "meta"
	tSlots      = "keyslots"
	tTenants    = "tenants"
	tTenantKeys = "tenant_keys"
	tUsers      = "users"
	tCAKeys     = "ca_keys"
	tCAs        = "cas"
	tProfiles   = "profiles"
	tCerts      = "certs"
	tCertDER    = "cert_der"
	tCRLs       = "crls"
	tAudit      = "audit"
)

// SchemaVersion is the current data schema version.
const SchemaVersion = 1

// SystemTenantID is the tenant that owns shared roots and Iridium's own CA.
const SystemTenantID = "system"

// Roles.
const (
	RoleSuperAdmin  = "super_admin"
	RoleTenantAdmin = "tenant_admin"
	RoleOperator    = "operator"
	RoleAuditor     = "auditor"
)

// Roles lists all roles in privilege order.
var Roles = []string{RoleSuperAdmin, RoleTenantAdmin, RoleOperator, RoleAuditor}

// RoleLabel returns a display label.
func RoleLabel(r string) string {
	switch r {
	case RoleSuperAdmin:
		return "Super admin"
	case RoleTenantAdmin:
		return "Tenant admin"
	case RoleOperator:
		return "Operator"
	case RoleAuditor:
		return "Auditor"
	}
	return r
}

// Tenant is an isolated environment.
type Tenant struct {
	ID                string    `json:"id"`
	Slug              string    `json:"slug"`
	Name              string    `json:"name"`
	Status            string    `json:"status"`    // active, suspended
	RootMode          string    `json:"root_mode"` // shared, dedicated
	AllowedDomains    []string  `json:"allowed_domains"`
	AllowedIPRanges   []string  `json:"allowed_ip_ranges"`
	MFAForAll         bool      `json:"mfa_for_all"`
	OperatorCanRevoke bool      `json:"operator_can_revoke"`
	OperatorCanKeygen bool      `json:"operator_can_keygen"`
	Created           time.Time `json:"created"`
	// DefaultSubject pre-fills C, ST, L, O and OU of new certificates.
	DefaultSubject pki.SubjectFields `json:"default_subject,omitempty"`
}

// NamePolicy returns the tenant's name policy.
func (t Tenant) NamePolicy() pki.NamePolicy {
	return pki.NamePolicy{AllowedDomains: t.AllowedDomains, AllowedIPRanges: t.AllowedIPRanges}
}

// TenantKey is a tenant's data encryption key wrapped by the master key.
type TenantKey struct {
	TenantID string    `json:"tenant_id"`
	Version  int       `json:"version"`
	MKID     string    `json:"mk_id"`
	Wrapped  []byte    `json:"wrapped"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
}

// User is a login account.
type User struct {
	ID                 string    `json:"id"`
	TenantID           string    `json:"tenant_id"` // empty for super admins
	Username           string    `json:"username"`
	Email              string    `json:"email"`
	Role               string    `json:"role"`
	PasswordHash       string    `json:"password_hash"`
	TOTPSecretEnc      []byte    `json:"totp_secret_enc,omitempty"`
	TOTPEnabled        bool      `json:"totp_enabled"`
	TOTPLastStep       int64     `json:"totp_last_step"`
	RecoveryHashes     []string  `json:"recovery_hashes,omitempty"`
	Status             string    `json:"status"` // active, disabled
	FailedLogins       int       `json:"failed_logins"`
	LockedUntil        time.Time `json:"locked_until"`
	MustChangePassword bool      `json:"must_change_password"`
	Created            time.Time `json:"created"`
	PasswordChanged    time.Time `json:"password_changed"`
	LastLogin          time.Time `json:"last_login"`
	Language           string    `json:"language,omitempty"` // "", "en" or "de"
}

// CA key backends.
const (
	BackendSoftware     = "software"      // encrypted under the tenant DEK, available while unsealed
	BackendSoftwareRoot = "software_root" // encrypted under a separate root passphrase, unlocked per operation
	BackendNone         = "none"          // key lives elsewhere (offline root)
)

// CAKey stores a CA private key.
type CAKey struct {
	ID         string              `json:"id"`
	TenantID   string              `json:"tenant_id"`
	Algorithm  string              `json:"algorithm"`
	Backend    string              `json:"backend"`
	PublicKey  []byte              `json:"public_key"` // SPKI DER
	SPKISHA256 []byte              `json:"spki_sha256"`
	DEKVersion int                 `json:"dek_version,omitempty"`
	Ciphertext []byte              `json:"ciphertext,omitempty"`
	RootKDF    *keystore.KDFParams `json:"root_kdf,omitempty"`
	Created    time.Time           `json:"created"`
}

// CA kinds, modes and statuses.
const (
	KindRoot         = "root"
	KindIntermediate = "intermediate"
	ModeOnline       = "online"
	ModeOffline      = "offline"
	StatusPending    = "pending"
	StatusActive     = "active"
	StatusRetired    = "retired"
	StatusRevoked    = "revoked"
)

// CA is a certificate authority.
type CA struct {
	ID              string               `json:"id"`
	TenantID        string               `json:"tenant_id"`
	Slug            string               `json:"slug"`
	Name            string               `json:"name"`
	ParentID        string               `json:"parent_id,omitempty"`
	Kind            string               `json:"kind"`
	Mode            string               `json:"mode"`
	Status          string               `json:"status"`
	KeyID           string               `json:"key_id"`
	KeyAlgorithm    string               `json:"key_algorithm"`
	CSRDER          []byte               `json:"csr_der,omitempty"`
	CertDER         []byte               `json:"cert_der,omitempty"`
	SubjectDN       string               `json:"subject_dn"`
	SerialHex       string               `json:"serial_hex,omitempty"`
	NotBefore       time.Time            `json:"not_before"`
	NotAfter        time.Time            `json:"not_after"`
	PathLen         int                  `json:"path_len"`
	NameConstraints *pki.NameConstraints `json:"name_constraints,omitempty"`
	IssuesLeaves    bool                 `json:"issues_leaves"`
	CRLValidityDays int                  `json:"crl_validity_days"`
	CRLDirty        bool                 `json:"crl_dirty"`
	RevokedAt       time.Time            `json:"revoked_at"`
	RevocationCode  int                  `json:"revocation_code"`
	Created         time.Time            `json:"created"`
}

// Cert returns the parsed certificate (nil while pending).
func (c CA) Cert() *x509.Certificate {
	if len(c.CertDER) == 0 {
		return nil
	}
	x, err := x509.ParseCertificate(c.CertDER)
	if err != nil {
		return nil
	}
	return x
}

// Certificate statuses.
const (
	CertActive  = "active"
	CertRevoked = "revoked"
)

// Cert is an issued end-entity certificate (metadata; DER in its own table).
type Cert struct {
	ID                string    `json:"id"`
	TenantID          string    `json:"tenant_id"`
	IssuerID          string    `json:"issuer_id"`
	ProfileID         string    `json:"profile_id"`
	ProfileRef        string    `json:"profile_ref"`
	SerialHex         string    `json:"serial_hex"`
	CommonName        string    `json:"common_name"`
	SANs              []string  `json:"sans"`
	SANSetHash        string    `json:"san_set_hash"`
	KeyType           string    `json:"key_type"`
	SPKISHA256        string    `json:"spki_sha256"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	Status            string    `json:"status"`
	Source            string    `json:"source"`
	RequestedBy       string    `json:"requested_by"`
	ACMEAccountID     string    `json:"acme_account_id,omitempty"`
	RenewedFrom       string    `json:"renewed_from,omitempty"`
	RevokedAt         time.Time `json:"revoked_at"`
	RevocationReason  int       `json:"revocation_reason"`
	RevokedBy         string    `json:"revoked_by,omitempty"`
	Created           time.Time `json:"created"`
	// RenewRequested asks ACME clients (via ARI) to renew immediately.
	RenewRequested time.Time `json:"renew_requested,omitempty"`
}

// Display status including derived "expired".
func (c Cert) DisplayStatus(now time.Time) string {
	if c.Status == CertRevoked {
		return "revoked"
	}
	if now.After(c.NotAfter) {
		return "expired"
	}
	return "active"
}

type certDER struct {
	DER []byte `json:"der"`
}

// CRLRecord is the latest CRL of a CA.
type CRLRecord struct {
	CAID       string    `json:"ca_id"`
	Number     int64     `json:"number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
	DER        []byte    `json:"der"`
	Source     string    `json:"source"` // generated, imported
}

// AuditEntry is one hash-chained audit record.
type AuditEntry struct {
	Seq        uint64         `json:"seq"`
	Time       time.Time      `json:"time"`
	TenantID   string         `json:"tenant_id,omitempty"`
	ActorType  string         `json:"actor_type"`
	ActorID    string         `json:"actor_id,omitempty"`
	ActorName  string         `json:"actor_name,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type,omitempty"`
	TargetID   string         `json:"target_id,omitempty"`
	Outcome    string         `json:"outcome"`
	Details    map[string]any `json:"details,omitempty"`
	PrevMAC    []byte         `json:"prev_mac"`
	MAC        []byte         `json:"mac"`
}

type auditHead struct {
	Seq uint64 `json:"seq"`
	MAC []byte `json:"mac"`
}

type setupState struct {
	Done     bool      `json:"done"`
	PKIHost  string    `json:"pki_host"`
	Created  time.Time `json:"created"`
	Topology string    `json:"topology"`
}

type schemaState struct {
	Version int `json:"version"`
}

type wrappedAppKey struct {
	MKID    string `json:"mk_id"`
	Wrapped []byte `json:"wrapped"`
}
