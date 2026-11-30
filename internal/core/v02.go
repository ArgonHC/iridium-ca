package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

const tTokens = "api_tokens"

// ---------------------------------------------------------------------------
// Certificate lookups and renewal requests (ARI, bulk actions, monitoring)

// CertBySerial finds a certificate of a tenant by serial number.
func (c *Core) CertBySerial(tenantID, serialHex string) (Cert, bool) {
	serialHex = strings.ToLower(strings.TrimLeft(serialHex, "0"))
	var out Cert
	found := false
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[Cert](tx, tCerts, func(x *Cert) bool {
			return x.TenantID == tenantID && strings.TrimLeft(strings.ToLower(x.SerialHex), "0") == serialHex
		})
		if len(list) > 0 {
			out, found = list[0], true
		}
		return nil
	})
	return out, found
}

// CertByFingerprint finds a certificate by SHA-256 fingerprint (hex).
func (c *Core) CertByFingerprint(tenantID, fp string) (Cert, bool) {
	fp = strings.ToLower(strings.ReplaceAll(fp, ":", ""))
	var out Cert
	found := false
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[Cert](tx, tCerts, func(x *Cert) bool {
			return (tenantID == "" || x.TenantID == tenantID) && x.FingerprintSHA256 == fp
		})
		if len(list) > 0 {
			out, found = list[0], true
		}
		return nil
	})
	return out, found
}

// Superseded reports whether a newer active certificate with the same names exists.
func (c *Core) Superseded(x Cert) bool {
	sup := false
	c.DB.View(func(tx *store.Tx) error { sup = c.IsSuperseded(tx, x); return nil })
	return sup
}

// Newest returns the newest active certificate with the same names as x.
func (c *Core) Newest(x Cert) Cert {
	best := x
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[Cert](tx, tCerts, func(o *Cert) bool {
			return o.TenantID == x.TenantID && o.SANSetHash == x.SANSetHash && o.Status == CertActive
		})
		for _, o := range list {
			if o.Created.After(best.Created) && !o.NotAfter.Before(best.NotAfter.Add(-24*time.Hour)) {
				best = o
			}
		}
		return nil
	})
	return best
}

// RequestRenewal marks certificates so ACME clients that support ARI renew
// them immediately.
func (c *Core) RequestRenewal(a Actor, ids []string) (int, error) {
	n := 0
	for _, id := range ids {
		x, err := c.Cert(a, id)
		if err != nil {
			continue
		}
		if err := c.require(a, PermIssue, x.TenantID); err != nil {
			return n, err
		}
		err = c.DB.Update(func(tx *store.Tx) error {
			var cur Cert
			if ok, _ := tx.Get(tCerts, id, &cur); !ok {
				return ErrNotFound
			}
			cur.RenewRequested = c.Now().UTC()
			if err := tx.Put(tCerts, id, cur); err != nil {
				return err
			}
			return c.auditTx(tx, a, "cert.renewal_requested", "cert", id, "success", map[string]any{"tenant": cur.TenantID, "cn": cur.CommonName})
		})
		if err == nil {
			n++
		}
	}
	return n, nil
}

// RenewalWindow implements the suggested window of ACME Renewal Information
// (RFC 9773): normally between 2/3 and 5/6 of the lifetime; in the past when
// the certificate is revoked or a renewal was requested.
func (c *Core) RenewalWindow(x Cert) (time.Time, time.Time) {
	now := c.Now().UTC()
	if x.Status == CertRevoked || !x.RenewRequested.IsZero() {
		return now.Add(-2 * time.Hour), now.Add(-time.Hour)
	}
	life := x.NotAfter.Sub(x.NotBefore)
	return x.NotAfter.Add(-life / 3), x.NotAfter.Add(-life / 6)
}

// ExpiryTimeline counts active, non-superseded certificates expiring in each
// of the next n weeks (index 0 = this week); the last bucket also holds
// already expired ones are not counted.
func (c *Core) ExpiryTimeline(tenantID string, weeks int) []int {
	out := make([]int, weeks)
	now := c.Now()
	for _, x := range c.ExpiringCerts(tenantID, time.Duration(weeks)*7*24*time.Hour) {
		i := int(x.NotAfter.Sub(now).Hours() / (24 * 7))
		if i >= 0 && i < weeks {
			out[i]++
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Audit stream and checkpoints

// AuditSince returns up to limit entries with a sequence number above after.
func (c *Core) AuditSince(after uint64, limit int) []AuditEntry {
	var out []AuditEntry
	c.DB.View(func(tx *store.Tx) error {
		for seq := after + 1; len(out) < limit; seq++ {
			var e AuditEntry
			if ok, _ := tx.Get(tAudit, auditKey(seq), &e); !ok {
				break
			}
			out = append(out, e)
		}
		return nil
	})
	return out
}

// AuditHeadSeq returns the sequence number of the newest audit entry.
func (c *Core) AuditHeadSeq() uint64 {
	var head auditHead
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "audit_head", &head); return nil })
	return head.Seq
}

// Checkpoint is a signed statement about the audit head.
type Checkpoint struct {
	Seq       uint64    `json:"seq"`
	MAC       string    `json:"mac"`
	Signature string    `json:"signature"`
	PublicKey string    `json:"public_key"`
	Time      time.Time `json:"time"`
}

// Text renders the checkpoint for logs and messages.
func (cp Checkpoint) Text() string {
	return fmt.Sprintf("iridium audit checkpoint seq=%d mac=%s sig=%s pub=%s", cp.Seq, cp.MAC, cp.Signature, cp.PublicKey)
}

// MakeCheckpoint signs the current audit head, logs it and records its
// sequence number.
func (c *Core) MakeCheckpoint() Checkpoint {
	var head auditHead
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "audit_head", &head); return nil })
	priv := ed25519.NewKeyFromSeed(keystore.SubKey(c.appKey, "audit-sign"))
	msg := []byte(fmt.Sprintf("iridium-audit-checkpoint|%d|%x", head.Seq, head.MAC))
	cp := Checkpoint{Seq: head.Seq, MAC: fmt.Sprintf("%x", head.MAC), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)),
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)), Time: c.Now().UTC()}
	c.Log.Info("audit checkpoint", "seq", cp.Seq, "mac", cp.MAC, "signature", cp.Signature, "public_key", cp.PublicKey)
	c.DB.Update(func(tx *store.Tx) error { return tx.Put(tMeta, "audit_checkpoint", cp) })
	return cp
}

// LastCheckpoint returns the newest checkpoint.
func (c *Core) LastCheckpoint() Checkpoint {
	var cp Checkpoint
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "audit_checkpoint", &cp); return nil })
	return cp
}

// ---------------------------------------------------------------------------
// API tokens

// APIToken authenticates API and metrics requests as a user.
type APIToken struct {
	ID       string    `json:"id"`
	UserID   string    `json:"user_id"`
	Name     string    `json:"name"`
	Hash     string    `json:"hash"`
	Prefix   string    `json:"prefix"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	LastUsed time.Time `json:"last_used"`
}

// ErrBadToken is returned for unknown, expired or disabled tokens.
var ErrBadToken = errors.New("invalid or expired API token")

func tokenHash(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

// CreateAPIToken creates a token for userID and returns it once.
func (c *Core) CreateAPIToken(a Actor, userID, name string, days int) (string, APIToken, error) {
	if a.Type != "cli" && a.ID != userID {
		return "", APIToken{}, ErrForbidden
	}
	u, err := c.User(userID)
	if err != nil {
		return "", APIToken{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return "", APIToken{}, errors.New("give the token a name (up to 64 characters)")
	}
	tok := "irt_" + auth.RandomToken(32)
	t := APIToken{ID: newID(), UserID: u.ID, Name: name, Hash: tokenHash(tok), Prefix: tok[:12], Created: c.Now().UTC()}
	if days > 0 {
		t.Expires = t.Created.AddDate(0, 0, days)
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tTokens, t.ID, t); err != nil {
			return err
		}
		return c.auditTx(tx, a, "api_token.create", "api_token", t.ID, "success", map[string]any{"tenant": u.TenantID, "user": u.Username, "name": name, "days": days})
	})
	return tok, t, err
}

// APITokens lists the tokens of a user.
func (c *Core) APITokens(userID string) []APIToken {
	var out []APIToken
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[APIToken](tx, tTokens, func(t *APIToken) bool { return t.UserID == userID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// DeleteAPIToken revokes a token of the acting user (or any token for CLI/super admins).
func (c *Core) DeleteAPIToken(a Actor, id string) error {
	return c.DB.Update(func(tx *store.Tx) error {
		var t APIToken
		if ok, _ := tx.Get(tTokens, id, &t); !ok {
			return ErrNotFound
		}
		if t.UserID != a.ID && a.Type != "cli" && a.Role != RoleSuperAdmin {
			return ErrForbidden
		}
		if err := tx.Delete(tTokens, id); err != nil {
			return err
		}
		return c.auditTx(tx, a, "api_token.delete", "api_token", id, "success", map[string]any{"name": t.Name})
	})
}

// AuthenticateToken resolves a bearer token.
func (c *Core) AuthenticateToken(tok string) (User, APIToken, error) {
	if !strings.HasPrefix(tok, "irt_") {
		return User{}, APIToken{}, ErrBadToken
	}
	h := tokenHash(tok)
	var t APIToken
	found := false
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[APIToken](tx, tTokens, func(x *APIToken) bool { return x.Hash == h })
		if len(list) == 1 {
			t, found = list[0], true
		}
		return nil
	})
	if !found || (!t.Expires.IsZero() && c.Now().After(t.Expires)) {
		return User{}, APIToken{}, ErrBadToken
	}
	u, err := c.User(t.UserID)
	if err != nil || u.Status != "active" {
		return User{}, APIToken{}, ErrBadToken
	}
	if c.Now().Sub(t.LastUsed) > 10*time.Minute {
		t.LastUsed = c.Now().UTC()
		c.DB.Update(func(tx *store.Tx) error { return tx.Put(tTokens, t.ID, t) })
	}
	return u, t, nil
}

// SetLanguage stores the UI language of a user ("", "en", "de").
func (c *Core) SetLanguage(a Actor, lang string) error {
	if lang != "" && lang != "en" && lang != "de" {
		return errors.New("unsupported language")
	}
	return c.DB.Update(func(tx *store.Tx) error {
		var u User
		if ok, _ := tx.Get(tUsers, a.ID, &u); !ok {
			return ErrNotFound
		}
		u.Language = lang
		return tx.Put(tUsers, u.ID, u)
	})
}

// ---------------------------------------------------------------------------
// Migration from a single-tier CA to a two-tier hierarchy

// MigrateInput describes the new hierarchy.
type MigrateInput struct {
	TenantID       string
	OrgName        string
	RootName       string
	IssuingName    string
	RootKeyType    string
	IssuingKeyType string
	RootPassphrase string
}

// MigrateToTwoTier creates a new root (protected by its own passphrase) and
// an issuing CA, and stops single-tier roots of the tenant from issuing new
// leaves. Existing certificates stay valid; their CRLs keep being published.
func (c *Core) MigrateToTwoTier(a Actor, in MigrateInput) (CA, CA, []string, error) {
	if err := c.require(a, PermCAs, in.TenantID); err != nil {
		return CA{}, CA{}, nil, err
	}
	if len([]rune(in.RootPassphrase)) < 16 {
		return CA{}, CA{}, nil, errors.New("the root passphrase needs at least 16 characters")
	}
	if in.OrgName == "" {
		in.OrgName = "Iridium"
	}
	if in.RootName == "" {
		in.RootName = in.OrgName + " Root CA R2"
	}
	if in.IssuingName == "" {
		in.IssuingName = in.OrgName + " Issuing CA 1"
	}
	if in.RootKeyType == "" {
		in.RootKeyType = pki.KeyECP384
	}
	if in.IssuingKeyType == "" {
		in.IssuingKeyType = pki.KeyECP384
	}
	var old []CA
	for _, ca := range c.CAsOf(in.TenantID) {
		if ca.Status == StatusActive && ca.Kind == KindRoot && ca.IssuesLeaves {
			old = append(old, ca)
		}
	}
	root, err := c.CreateRoot(a, CreateRootInput{TenantID: in.TenantID, Name: in.RootName,
		Subject: pkix.Name{CommonName: in.RootName, Organization: []string{in.OrgName}}, KeyType: in.RootKeyType, Days: 7300, RootPassphrase: in.RootPassphrase})
	if err != nil {
		return CA{}, CA{}, nil, err
	}
	inter, err := c.CreateIntermediate(a, CreateIntermediateInput{TenantID: in.TenantID, Name: in.IssuingName,
		Subject: pkix.Name{CommonName: in.IssuingName, Organization: []string{in.OrgName}}, KeyType: in.IssuingKeyType, Days: 1825,
		ParentID: root.ID, RootPassphrase: in.RootPassphrase})
	if err != nil {
		return root, CA{}, nil, err
	}
	var oldIDs []string
	for _, o := range old {
		oldIDs = append(oldIDs, o.ID)
		c.DB.Update(func(tx *store.Tx) error {
			var cur CA
			if ok, _ := tx.Get(tCAs, o.ID, &cur); !ok {
				return nil
			}
			cur.IssuesLeaves = false
			if err := tx.Put(tCAs, cur.ID, cur); err != nil {
				return err
			}
			return c.auditTx(tx, a, "ca.migrated", "ca", cur.ID, "success", map[string]any{"tenant": cur.TenantID, "successor": inter.ID})
		})
	}
	return root, inter, oldIDs, nil
}

// ---------------------------------------------------------------------------
// Remote backup copies (WebDAV)

// RemoteStatus describes the last remote copy.
type RemoteStatus struct {
	LastSuccess time.Time `json:"last_success"`
	LastAttempt time.Time `json:"last_attempt"`
	LastError   string    `json:"last_error"`
	LastFile    string    `json:"last_file"`
}

// SaveRemoteBackup stores the WebDAV target. An empty password keeps the old one.
func (c *Core) SaveRemoteBackup(a Actor, rawURL, user, password string, keep int) error {
	if err := c.require(a, PermSystem, ""); err != nil {
		return err
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("the WebDAV URL must look like https://host/path/")
		}
		if !strings.HasSuffix(rawURL, "/") {
			rawURL += "/"
		}
	}
	if keep < 0 || keep > 365 {
		return errors.New("keep must be between 0 and 365")
	}
	s := c.Settings()
	s.RemoteURL, s.RemoteUser, s.RemoteKeep = rawURL, strings.TrimSpace(user), keep
	if password != "" {
		enc, err := c.AppSecret([]byte(password), "remote-backup")
		if err != nil {
			return err
		}
		s.RemotePassEnc = enc
	}
	if rawURL == "" {
		s.RemotePassEnc, s.RemoteUser = nil, ""
	}
	return c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tMeta, "settings", s); err != nil {
			return err
		}
		return c.auditTx(tx, a, "settings.remote_backup", "settings", "global", "success", map[string]any{"url": rawURL, "user": s.RemoteUser, "keep": keep})
	})
}

// RemoteBackupStatus returns the state of remote copies.
func (c *Core) RemoteBackupStatus() RemoteStatus {
	var st RemoteStatus
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "remote_backup", &st); return nil })
	return st
}

func (c *Core) remoteClient() *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, t := range c.Tenants(Actor{Type: "system"}) {
		for _, ca := range c.CAsOf(t.ID) {
			if x := ca.Cert(); x != nil {
				pool.AddCert(x)
			}
		}
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }}
}

func (c *Core) davRequest(cl *http.Client, method, target string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	s := c.Settings()
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return nil, err
	}
	if s.RemoteUser != "" {
		pw := ""
		if len(s.RemotePassEnc) > 0 {
			if b, err := c.OpenAppSecret(s.RemotePassEnc, "remote-backup"); err == nil {
				pw = string(b)
			}
		}
		req.SetBasicAuth(s.RemoteUser, pw)
	}
	req.Header.Set("User-Agent", "Iridium-Backup")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return cl.Do(req)
}

// CopyBackupRemote uploads a local backup file to the WebDAV target and
// prunes old remote copies.
func (c *Core) CopyBackupRemote(file string) error {
	s := c.Settings()
	if s.RemoteURL == "" {
		return errors.New("no remote backup target configured")
	}
	st := c.RemoteBackupStatus()
	st.LastAttempt = c.Now().UTC()
	err := func() error {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		cl := c.remoteClient()
		if resp, err := c.davRequest(cl, "MKCOL", s.RemoteURL, nil, nil); err == nil {
			resp.Body.Close()
		}
		name := filepath.Base(file)
		resp, err := c.davRequest(cl, http.MethodPut, s.RemoteURL+url.PathEscape(name), f, map[string]string{"Content-Type": "application/gzip"})
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("upload failed: HTTP %d", resp.StatusCode)
		}
		st.LastFile = name
		if s.RemoteKeep > 0 {
			c.pruneRemote(cl, s)
		}
		return nil
	}()
	if err != nil {
		st.LastError = err.Error()
	} else {
		st.LastError, st.LastSuccess = "", st.LastAttempt
	}
	c.DB.Update(func(tx *store.Tx) error { return tx.Put(tMeta, "remote_backup", st) })
	outcome := "success"
	if err != nil {
		outcome = "failure"
	}
	c.Audit(Actor{Type: "system", Name: "backup"}, "backup.remote_copy", "backup", filepath.Base(file), outcome, map[string]any{"error": st.LastError})
	return err
}

func (c *Core) pruneRemote(cl *http.Client, s Settings) {
	resp, err := c.davRequest(cl, "PROPFIND", s.RemoteURL, strings.NewReader(`<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>`),
		map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var ms struct {
		Responses []struct {
			Href string `xml:"href"`
		} `xml:"response"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if xml.Unmarshal(data, &ms) != nil {
		return
	}
	var names []string
	for _, r := range ms.Responses {
		h, _ := url.PathUnescape(r.Href)
		n := path.Base(strings.TrimSuffix(h, "/"))
		if strings.HasPrefix(n, "iridium-") && strings.HasSuffix(n, ".tar.gz") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for len(names) > s.RemoteKeep {
		if r, err := c.davRequest(cl, http.MethodDelete, s.RemoteURL+url.PathEscape(names[0]), nil, nil); err == nil {
			r.Body.Close()
		}
		names = names[1:]
	}
}

// LatestBackup returns the newest local backup file.
func LatestBackup(dir string) (string, time.Time) {
	files, _ := filepath.Glob(filepath.Join(dir, "iridium-*.tar.gz"))
	var best string
	var bt time.Time
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(bt) {
			best, bt = f, st.ModTime()
		}
	}
	return best, bt
}

// ---------------------------------------------------------------------------
// Helpers for exports

// CertPEMChain returns leaf + issuing chain (without root) as PEM.
func (c *Core) CertPEMChain(a Actor, id string) ([]byte, error) {
	x, chain, err := c.CertX509(a, id)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Write(pki.PEMCert(x.Raw))
	for _, ch := range chain {
		if !bytes.Equal(ch.RawIssuer, ch.RawSubject) {
			b.Write(pki.PEMCert(ch.Raw))
		}
	}
	return b.Bytes(), nil
}

// KeyBackend returns the key backend of a CA (software, software_root, none).
func (c *Core) KeyBackend(ca CA) string {
	var key CAKey
	c.DB.View(func(tx *store.Tx) error { tx.Get(tCAKeys, ca.KeyID, &key); return nil })
	return key.Backend
}
