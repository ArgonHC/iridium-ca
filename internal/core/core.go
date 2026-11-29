package core

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// Errors returned to callers (and shown in the UI).
var (
	ErrNotFound      = errors.New("not found")
	ErrForbidden     = errors.New("permission denied")
	ErrNotSetup      = errors.New("iridium is not initialised: run 'iridium setup'")
	ErrSealed        = keystore.ErrSealed
	ErrRootPassphase = errors.New("this operation needs the root passphrase")
)

// Core bundles the domain services.
type Core struct {
	DB     *store.DB
	Keys   *keystore.Manager
	Cfg    *config.Config
	Log    *slog.Logger
	appKey []byte
	Now    func() time.Time

	sigMu   sync.Mutex
	signers map[string]crypto.Signer // decrypted software CA keys while unsealed

	// OnSeal/OnUnseal hooks (e.g. notifications); optional.
	OnUnseal func()
}

// New wires a Core around an open store. appKey must be 32 bytes.
func New(db *store.DB, cfg *config.Config, appKey []byte, log *slog.Logger) (*Core, error) {
	if len(appKey) != 32 {
		return nil, errors.New("app key must be 32 bytes")
	}
	if log == nil {
		log = slog.Default()
	}
	c := &Core{DB: db, Keys: &keystore.Manager{}, Cfg: cfg, Log: log, appKey: appKey, Now: time.Now, signers: map[string]crypto.Signer{}}
	return c, nil
}

// Migrate brings the schema to the current version.
func (c *Core) Migrate() error {
	return c.DB.Update(func(tx *store.Tx) error {
		var s schemaState
		ok, err := tx.Get(tMeta, "schema", &s)
		if err != nil {
			return err
		}
		if ok && s.Version > SchemaVersion {
			return fmt.Errorf("data schema v%d is newer than this binary supports (v%d); install a newer release", s.Version, SchemaVersion)
		}
		if !ok || s.Version < SchemaVersion {
			// v1 is the first schema: nothing to transform yet.
			return tx.Put(tMeta, "schema", schemaState{Version: SchemaVersion})
		}
		return nil
	})
}

// CheckSchema fails if the stored schema does not match this binary.
func (c *Core) CheckSchema() error {
	var s schemaState
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tMeta, "schema", &s); return nil })
	if ok && s.Version != SchemaVersion {
		return fmt.Errorf("data schema is v%d, this binary expects v%d: run 'iridium migrate' (update.sh does this)", s.Version, SchemaVersion)
	}
	return nil
}

// IsSetup reports whether initial setup has completed.
func (c *Core) IsSetup() bool {
	var s setupState
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "setup", &s); return nil })
	return s.Done
}

// SetupParams configures the first start.
type SetupParams struct {
	AdminUsername  string
	AdminPassword  string
	Passphrase     string
	RootPassphrase string
	Topology       string // two-tier, offline-root, single-tier
	OrgName        string
	RootKeyType    string
	AllowedDomains []string
}

// Topologies.
const (
	TopologyTwoTier    = "two-tier"
	TopologyOffline    = "offline-root"
	TopologySingleTier = "single-tier"
)

// Setup initialises an empty store. It returns the formatted recovery key,
// which must be shown to the operator exactly once.
func (c *Core) Setup(p SetupParams) (string, error) {
	if c.IsSetup() {
		return "", errors.New("already initialised")
	}
	if err := auth.CheckPasswordPolicy(p.AdminPassword, p.AdminUsername); err != nil {
		return "", fmt.Errorf("admin password: %w", err)
	}
	if len([]rune(p.Passphrase)) < 16 {
		return "", errors.New("the unseal passphrase needs at least 16 characters")
	}
	if p.Topology == "" {
		p.Topology = TopologyTwoTier
	}
	if p.Topology == TopologyTwoTier {
		if len([]rune(p.RootPassphrase)) < 16 {
			return "", errors.New("the root passphrase needs at least 16 characters")
		}
		if p.RootPassphrase == p.Passphrase {
			return "", errors.New("the root passphrase must differ from the unseal passphrase")
		}
	}
	if p.RootKeyType == "" {
		p.RootKeyType = pki.KeyECP384
	}
	if p.OrgName == "" {
		p.OrgName = "Iridium"
	}
	if err := validUsername(p.AdminUsername); err != nil {
		return "", err
	}
	pwHash, err := auth.HashPassword(p.AdminPassword)
	if err != nil {
		return "", err
	}
	mk := keystore.RandomKey()
	mkID := keystore.RandomID()[:12]
	slot, err := keystore.NewPassphraseSlot(mk, mkID, "primary passphrase", p.Passphrase, keystore.DefaultSlotIterations)
	if err != nil {
		return "", err
	}
	rk := keystore.RandomKey()
	rslot, err := keystore.NewRawSlot(mk, mkID, keystore.SlotRecovery, "recovery key", rk)
	if err != nil {
		return "", err
	}
	wrappedApp, err := keystore.Encrypt(mk, c.appKey, []byte("iridium/app-key/v1|"+mkID))
	if err != nil {
		return "", err
	}
	now := c.Now().UTC()
	sys := Tenant{ID: SystemTenantID, Slug: "system", Name: "System", Status: "active", RootMode: "shared",
		AllowedDomains: p.AllowedDomains, MFAForAll: true, Created: now}
	admin := User{ID: newID(), Username: strings.ToLower(p.AdminUsername), Role: RoleSuperAdmin, PasswordHash: pwHash,
		Status: "active", Created: now, PasswordChanged: now}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tSlots, slot.ID, slot); err != nil {
			return err
		}
		if err := tx.Put(tSlots, rslot.ID, rslot); err != nil {
			return err
		}
		if err := tx.Put(tMeta, "app_key", wrappedAppKey{MKID: mkID, Wrapped: wrappedApp}); err != nil {
			return err
		}
		if err := tx.Put(tTenants, sys.ID, sys); err != nil {
			return err
		}
		if err := tx.Put(tUsers, admin.ID, admin); err != nil {
			return err
		}
		return tx.Put(tMeta, "setup", setupState{Done: false, PKIHost: c.Cfg.PKIHost, Created: now, Topology: p.Topology})
	})
	if err != nil {
		return "", err
	}
	c.Keys.Load(mk, mkID)
	if err := c.ensureTenantKey(SystemTenantID); err != nil {
		return "", err
	}
	actor := Actor{Type: "cli", Name: "setup"}
	subj := func(cn string) pkix.Name { return pkix.Name{CommonName: cn, Organization: []string{p.OrgName}} }
	switch p.Topology {
	case TopologySingleTier:
		if _, err := c.CreateRoot(actor, CreateRootInput{TenantID: SystemTenantID, Name: "System Root", Subject: subj(p.OrgName + " Root CA"),
			KeyType: p.RootKeyType, Days: 3650, SingleTier: true}); err != nil {
			return "", err
		}
	case TopologyTwoTier:
		root, err := c.CreateRoot(actor, CreateRootInput{TenantID: SystemTenantID, Name: "System Root", Subject: subj(p.OrgName + " Root CA R1"),
			KeyType: p.RootKeyType, Days: 7300, RootPassphrase: p.RootPassphrase})
		if err != nil {
			return "", err
		}
		if _, err := c.CreateIntermediate(actor, CreateIntermediateInput{TenantID: SystemTenantID, Name: "System Issuing CA",
			Subject: subj(p.OrgName + " Issuing CA 1"), KeyType: pki.KeyECP384, Days: 1825, ParentID: root.ID, RootPassphrase: p.RootPassphrase}); err != nil {
			return "", err
		}
	case TopologyOffline:
		// The operator imports the offline root and a signed intermediate later.
	default:
		return "", fmt.Errorf("unknown topology %q", p.Topology)
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tMeta, "setup", setupState{Done: true, PKIHost: c.Cfg.PKIHost, Created: now, Topology: p.Topology}); err != nil {
			return err
		}
		return c.auditTx(tx, actor, "system.setup", "system", "", "success", map[string]any{"topology": p.Topology, "admin": admin.Username})
	})
	if err != nil {
		return "", err
	}
	return keystore.FormatRecoveryKey(rk), nil
}

// Unseal loads the master key with a passphrase or a recovery key.
func (c *Core) Unseal(actor Actor, secret string) error {
	if c.Keys.Unsealed() {
		return nil
	}
	slots, err := c.slots()
	if err != nil {
		return err
	}
	var mk []byte
	var mkID string
	for _, s := range slots {
		switch s.Kind {
		case keystore.SlotPassphrase:
			if k, err := s.UnwrapPassphrase(secret); err == nil {
				mk, mkID = k, s.MKID
			}
		case keystore.SlotRecovery:
			if raw, err := keystore.ParseRecoveryKey(secret); err == nil {
				if k, err := s.UnwrapRaw(raw); err == nil {
					mk, mkID = k, s.MKID
				}
			}
		}
		if mk != nil {
			break
		}
	}
	if mk == nil {
		c.Audit(actor, "system.unseal", "system", "", "failure", nil)
		return errors.New("wrong passphrase or recovery key")
	}
	return c.finishUnseal(actor, mk, mkID)
}

// UnsealWithCredential unseals using a systemd credential slot secret.
func (c *Core) UnsealWithCredential(secret []byte) error {
	slots, err := c.slots()
	if err != nil {
		return err
	}
	for _, s := range slots {
		if s.Kind != keystore.SlotCredential {
			continue
		}
		if mk, err := s.UnwrapRaw(secret); err == nil {
			return c.finishUnseal(Actor{Type: "system", Name: "auto-unseal"}, mk, s.MKID)
		}
	}
	return errors.New("no matching credential key slot")
}

func (c *Core) finishUnseal(actor Actor, mk []byte, mkID string) error {
	var w wrappedAppKey
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "app_key", &w); return nil })
	if len(w.Wrapped) > 0 {
		ak, err := keystore.Decrypt(mk, w.Wrapped, []byte("iridium/app-key/v1|"+w.MKID))
		if err != nil || !bytes.Equal(ak, c.appKey) {
			c.Log.Warn("the loaded app key differs from the one stored at setup; TOTP secrets and audit MACs may not verify")
		}
	}
	c.Keys.Load(mk, mkID)
	c.Audit(actor, "system.unseal", "system", "", "success", nil)
	if c.OnUnseal != nil {
		go c.OnUnseal()
	}
	return nil
}

// RecoverAppKey returns the app key stored at setup (needed after a restore
// onto a new host). It requires the unseal passphrase or recovery key.
func RecoverAppKey(db *store.DB, secret string) ([]byte, error) {
	var slots []keystore.Slot
	var w wrappedAppKey
	db.View(func(tx *store.Tx) error {
		slots, _ = store.All[keystore.Slot](tx, tSlots, nil)
		tx.Get(tMeta, "app_key", &w)
		return nil
	})
	for _, s := range slots {
		var mk []byte
		switch s.Kind {
		case keystore.SlotPassphrase:
			mk, _ = s.UnwrapPassphrase(secret)
		case keystore.SlotRecovery:
			if raw, err := keystore.ParseRecoveryKey(secret); err == nil {
				mk, _ = s.UnwrapRaw(raw)
			}
		}
		if mk != nil {
			return keystore.Decrypt(mk, w.Wrapped, []byte("iridium/app-key/v1|"+w.MKID))
		}
	}
	return nil, errors.New("wrong passphrase or recovery key")
}

// Seal wipes all key material from memory.
func (c *Core) Seal(actor Actor) {
	c.Keys.Seal()
	c.sigMu.Lock()
	c.signers = map[string]crypto.Signer{}
	c.sigMu.Unlock()
	c.Audit(actor, "system.seal", "system", "", "success", nil)
}

func (c *Core) slots() ([]keystore.Slot, error) {
	var out []keystore.Slot
	err := c.DB.View(func(tx *store.Tx) error {
		var err error
		out, err = store.All[keystore.Slot](tx, tSlots, nil)
		return err
	})
	return out, err
}

// Slots lists key slots (without secrets).
func (c *Core) Slots() []keystore.Slot { s, _ := c.slots(); return s }

// AddCredentialSlot adds a high-entropy credential slot for auto-unseal and
// returns the raw secret (to be encrypted with systemd-creds).
func (c *Core) AddCredentialSlot(actor Actor, label string) ([]byte, error) {
	secret := keystore.RandomKey()
	var slot keystore.Slot
	err := c.Keys.WithMK(func(mk []byte) error {
		var err error
		slot, err = keystore.NewRawSlot(mk, c.Keys.MKID(), keystore.SlotCredential, label, secret)
		return err
	})
	if err != nil {
		return nil, err
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tSlots, slot.ID, slot); err != nil {
			return err
		}
		return c.auditTx(tx, actor, "keyslot.add", "keyslot", slot.ID, "success", map[string]any{"kind": slot.Kind, "label": label})
	})
	return secret, err
}

// RemoveCredentialSlot deletes a credential (auto-unseal) slot. Passphrase
// and recovery slots cannot be removed this way.
func (c *Core) RemoveCredentialSlot(actor Actor, id string) error {
	return c.DB.Update(func(tx *store.Tx) error {
		var s keystore.Slot
		if ok, err := tx.Get(tSlots, id, &s); err != nil || !ok {
			return ErrNotFound
		}
		if s.Kind != keystore.SlotCredential {
			return errors.New("only credential slots can be removed")
		}
		if err := tx.Delete(tSlots, id); err != nil {
			return err
		}
		return c.auditTx(tx, actor, "keyslot.remove", "keyslot", id, "success", map[string]any{"kind": s.Kind, "label": s.Label})
	})
}

// ChangePassphrase replaces the passphrase slot after verifying the old one.
func (c *Core) ChangePassphrase(actor Actor, oldPass, newPass string) error {
	if len([]rune(newPass)) < 16 {
		return errors.New("the new passphrase needs at least 16 characters")
	}
	slots, _ := c.slots()
	for _, s := range slots {
		if s.Kind != keystore.SlotPassphrase {
			continue
		}
		mk, err := s.UnwrapPassphrase(oldPass)
		if err != nil {
			continue
		}
		ns, err := keystore.NewPassphraseSlot(mk, s.MKID, s.Label, newPass, keystore.DefaultSlotIterations)
		if err != nil {
			return err
		}
		return c.DB.Update(func(tx *store.Tx) error {
			tx.Delete(tSlots, s.ID)
			if err := tx.Put(tSlots, ns.ID, ns); err != nil {
				return err
			}
			return c.auditTx(tx, actor, "keyslot.passphrase_changed", "keyslot", ns.ID, "success", nil)
		})
	}
	// Lost passphrase: the recovery key may replace the passphrase slot(s).
	for _, s := range slots {
		if s.Kind != keystore.SlotRecovery {
			continue
		}
		raw, err := keystore.ParseRecoveryKey(oldPass)
		if err != nil {
			break
		}
		mk, err := s.UnwrapRaw(raw)
		if err != nil {
			continue
		}
		ns, err := keystore.NewPassphraseSlot(mk, s.MKID, "primary passphrase", newPass, keystore.DefaultSlotIterations)
		if err != nil {
			return err
		}
		return c.DB.Update(func(tx *store.Tx) error {
			for _, old := range slots {
				if old.Kind == keystore.SlotPassphrase {
					tx.Delete(tSlots, old.ID)
				}
			}
			if err := tx.Put(tSlots, ns.ID, ns); err != nil {
				return err
			}
			return c.auditTx(tx, actor, "keyslot.passphrase_reset", "keyslot", ns.ID, "success", map[string]any{"via": "recovery key"})
		})
	}
	return errors.New("current passphrase (or recovery key) is wrong")
}

// AppSecret encrypts small secrets (TOTP seeds, EAB keys, SMTP passwords)
// under a key derived from the app key, which is available while sealed.
func (c *Core) AppSecret(plain []byte, purpose string) ([]byte, error) {
	return keystore.Encrypt(keystore.SubKey(c.appKey, "app-secret"), plain, []byte(purpose))
}

// OpenAppSecret reverses AppSecret.
func (c *Core) OpenAppSecret(blob []byte, purpose string) ([]byte, error) {
	return keystore.Decrypt(keystore.SubKey(c.appKey, "app-secret"), blob, []byte(purpose))
}

// ensureTenantKey creates the tenant DEK if missing (requires unsealed).
func (c *Core) ensureTenantKey(tenantID string) error {
	var exists bool
	c.DB.View(func(tx *store.Tx) error { exists = tx.Has(tTenantKeys, tenantID+"|1"); return nil })
	if exists {
		return nil
	}
	return c.Keys.WithMK(func(mk []byte) error {
		dek := keystore.RandomKey()
		w, err := keystore.Encrypt(mk, dek, keystore.TenantKeyAAD(tenantID, 1))
		if err != nil {
			return err
		}
		tk := TenantKey{TenantID: tenantID, Version: 1, MKID: c.Keys.MKID(), Wrapped: w, Status: "active", Created: c.Now().UTC()}
		return c.DB.Update(func(tx *store.Tx) error { return tx.Put(tTenantKeys, tenantID+"|1", tk) })
	})
}

func (c *Core) tenantDEK(tenantID string, version int) ([]byte, error) {
	var tk TenantKey
	var ok bool
	c.DB.View(func(tx *store.Tx) error {
		ok, _ = tx.Get(tTenantKeys, fmt.Sprintf("%s|%d", tenantID, version), &tk)
		return nil
	})
	if !ok {
		return nil, fmt.Errorf("tenant key %s v%d missing", tenantID, version)
	}
	var dek []byte
	err := c.Keys.WithMK(func(mk []byte) error {
		var err error
		dek, err = keystore.Decrypt(mk, tk.Wrapped, keystore.TenantKeyAAD(tenantID, version))
		return err
	})
	return dek, err
}

// newCAKey generates and encrypts a CA key.
func (c *Core) newCAKey(tenantID, keyType, backend, rootPass string) (CAKey, crypto.Signer, error) {
	signer, err := pki.GenerateKey(keyType)
	if err != nil {
		return CAKey{}, nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return CAKey{}, nil, err
	}
	spki, _ := pki.SPKIHash(signer.Public())
	k := CAKey{ID: newID(), TenantID: tenantID, Algorithm: keyType, Backend: backend, PublicKey: pub, SPKISHA256: spki, Created: c.Now().UTC()}
	der, err := pki.MarshalPrivateKey(signer)
	if err != nil {
		return CAKey{}, nil, err
	}
	switch backend {
	case BackendSoftware:
		if err := c.ensureTenantKey(tenantID); err != nil {
			return CAKey{}, nil, err
		}
		dek, err := c.tenantDEK(tenantID, 1)
		if err != nil {
			return CAKey{}, nil, err
		}
		k.DEKVersion = 1
		if k.Ciphertext, err = keystore.Encrypt(dek, der, keystore.CAKeyAAD(tenantID, k.ID)); err != nil {
			return CAKey{}, nil, err
		}
	case BackendSoftwareRoot:
		p := keystore.NewKDFParams(keystore.DefaultSlotIterations)
		kek, err := p.Derive(rootPass)
		if err != nil {
			return CAKey{}, nil, err
		}
		k.RootKDF = &p
		if k.Ciphertext, err = keystore.Encrypt(kek, der, keystore.CAKeyAAD(tenantID, k.ID)); err != nil {
			return CAKey{}, nil, err
		}
	default:
		return CAKey{}, nil, fmt.Errorf("cannot generate keys for backend %s", backend)
	}
	return k, signer, nil
}

// Signer returns the private key of a CA. Root keys protected by a root
// passphrase need rootPass; software keys need the store to be unsealed.
func (c *Core) Signer(ca CA, rootPass string) (crypto.Signer, error) {
	var k CAKey
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tCAKeys, ca.KeyID, &k); return nil })
	if !ok {
		return nil, fmt.Errorf("key for CA %s not found", ca.Name)
	}
	switch k.Backend {
	case BackendSoftware:
		c.sigMu.Lock()
		s, cached := c.signers[k.ID]
		c.sigMu.Unlock()
		if cached && c.Keys.Unsealed() {
			return s, nil
		}
		dek, err := c.tenantDEK(k.TenantID, k.DEKVersion)
		if err != nil {
			return nil, err
		}
		der, err := keystore.Decrypt(dek, k.Ciphertext, keystore.CAKeyAAD(k.TenantID, k.ID))
		if err != nil {
			return nil, err
		}
		s, err = pki.ParsePrivateKey(der)
		if err != nil {
			return nil, err
		}
		c.sigMu.Lock()
		c.signers[k.ID] = s
		c.sigMu.Unlock()
		return s, nil
	case BackendSoftwareRoot:
		if rootPass == "" || k.RootKDF == nil {
			return nil, ErrRootPassphase
		}
		kek, err := k.RootKDF.Derive(rootPass)
		if err != nil {
			return nil, err
		}
		der, err := keystore.Decrypt(kek, k.Ciphertext, keystore.CAKeyAAD(k.TenantID, k.ID))
		if err != nil {
			return nil, errors.New("wrong root passphrase")
		}
		return pki.ParsePrivateKey(der)
	default:
		return nil, fmt.Errorf("the key of %s is kept offline; use 'iridium offline' on the air-gapped host", ca.Name)
	}
}

// Actor identifies who performs an action.
type Actor struct {
	Type     string // user, acme, system, cli
	ID       string
	Name     string
	TenantID string
	Role     string
	IP       string
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$`)

func validSlug(s string) error {
	if !idRe.MatchString(s) {
		return errors.New("use 2-32 lower-case letters, digits or '-' (not at the start or end)")
	}
	return nil
}

var userRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)

func validUsername(s string) error {
	if !userRe.MatchString(s) {
		return errors.New("usernames use 2-64 letters, digits, '.', '_' or '-'")
	}
	return nil
}

func newID() string { return keystore.RandomID() }
