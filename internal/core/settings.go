package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/store"
)

// Settings are global, super-admin managed options.
type Settings struct {
	SMTPHost         string   `json:"smtp_host"`
	SMTPPort         int      `json:"smtp_port"`
	SMTPUser         string   `json:"smtp_user"`
	SMTPPasswordEnc  []byte   `json:"smtp_password_enc,omitempty"`
	SMTPFrom         string   `json:"smtp_from"`
	SMTPTLS          string   `json:"smtp_tls"` // starttls, implicit, none
	WebhookAllowlist []string `json:"webhook_allowlist"`
	// Remote backup copy (WebDAV).
	RemoteURL     string `json:"remote_url,omitempty"`
	RemoteUser    string `json:"remote_user,omitempty"`
	RemotePassEnc []byte `json:"remote_pass_enc,omitempty"`
	RemoteKeep    int    `json:"remote_keep,omitempty"`
}

// Settings returns the global settings.
func (c *Core) Settings() Settings {
	s := Settings{SMTPPort: 587, SMTPTLS: "starttls"}
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "settings", &s); return nil })
	return s
}

// SaveSettings stores global settings. An empty password keeps the old one.
func (c *Core) SaveSettings(a Actor, s Settings, smtpPassword string) error {
	if err := c.require(a, PermSystem, ""); err != nil {
		return err
	}
	if s.SMTPTLS != "starttls" && s.SMTPTLS != "implicit" && s.SMTPTLS != "none" {
		return errors.New("SMTP TLS must be starttls, implicit or none")
	}
	old := c.Settings()
	s.SMTPPasswordEnc = old.SMTPPasswordEnc
	s.RemoteURL, s.RemoteUser, s.RemotePassEnc, s.RemoteKeep = old.RemoteURL, old.RemoteUser, old.RemotePassEnc, old.RemoteKeep
	if smtpPassword != "" {
		enc, err := c.AppSecret([]byte(smtpPassword), "smtp")
		if err != nil {
			return err
		}
		s.SMTPPasswordEnc = enc
	}
	var allow []string
	for _, h := range s.WebhookAllowlist {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allow = append(allow, h)
		}
	}
	s.WebhookAllowlist = allow
	return c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tMeta, "settings", s); err != nil {
			return err
		}
		return c.auditTx(tx, a, "settings.update", "settings", "global", "success", map[string]any{
			"smtp_host": s.SMTPHost, "smtp_tls": s.SMTPTLS, "webhook_allowlist": s.WebhookAllowlist, "smtp_password_changed": smtpPassword != ""})
	})
}

// SMTPPassword decrypts the stored SMTP password.
func (c *Core) SMTPPassword() string {
	s := c.Settings()
	if len(s.SMTPPasswordEnc) == 0 {
		return ""
	}
	b, err := c.OpenAppSecret(s.SMTPPasswordEnc, "smtp")
	if err != nil {
		return ""
	}
	return string(b)
}

// Maintain re-signs CRLs that are dirty or past half their lifetime. It runs
// periodically while unsealed.
func (c *Core) Maintain() {
	if !c.Keys.Unsealed() {
		return
	}
	now := c.Now()
	for _, ca := range c.CAsOf("") {
		if ca.Mode != ModeOnline || (ca.Status != StatusActive && ca.Status != StatusRetired) || now.After(ca.NotAfter) {
			continue
		}
		var key CAKey
		c.DB.View(func(tx *store.Tx) error { tx.Get(tCAKeys, ca.KeyID, &key); return nil })
		if key.Backend != BackendSoftware {
			continue // root keys need the root passphrase; alerts remind the operator
		}
		crl, ok := c.LatestCRL(ca.ID)
		half := time.Duration(ca.CRLValidityDays) * 12 * time.Hour
		if ca.CRLDirty || !ok || crl.NextUpdate.Sub(now) < half || now.Sub(crl.ThisUpdate) > 24*time.Hour {
			if err := c.RefreshCRL(Actor{Type: "system", Name: "scheduler"}, ca.ID, ""); err != nil {
				c.Log.Error("CRL refresh failed", "ca", ca.Name, "err", err)
			}
		}
	}
}

// BackupManifest describes a backup archive.
type BackupManifest struct {
	Format    int       `json:"format"`
	Version   string    `json:"version"`
	Schema    int       `json:"schema"`
	Created   time.Time `json:"created"`
	PKIHost   string    `json:"pki_host"`
	Note      string    `json:"note"`
	FileNames []string  `json:"files"`
}

// WriteBackup writes a gzip'ed tar archive with a consistent store snapshot,
// a manifest and any extra files (e.g. the config file).
func WriteBackup(db *store.DB, w io.Writer, version, pkiHost string, extra map[string][]byte) error {
	var snap bytes.Buffer
	if err := db.WriteSnapshot(&snap); err != nil {
		return err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	files := map[string][]byte{"snapshot.json": snap.Bytes()}
	for k, v := range extra {
		files[k] = v
	}
	m := BackupManifest{Format: 1, Version: version, Schema: SchemaVersion, Created: time.Now().UTC(), PKIHost: pkiHost,
		Note: "CA keys inside snapshot.json are encrypted; restoring needs the unseal passphrase or the recovery key."}
	for k := range files {
		m.FileNames = append(m.FileNames, k)
	}
	sort.Strings(m.FileNames)
	mb, _ := json.MarshalIndent(m, "", "  ")
	files["manifest.json"] = mb
	names := append([]string{"manifest.json"}, m.FileNames...)
	for _, name := range names {
		data := files[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: m.Created}); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// ReadBackup extracts the files of a backup archive.
func ReadBackup(r io.Reader) (BackupManifest, map[string][]byte, error) {
	var m BackupManifest
	gz, err := gzip.NewReader(r)
	if err != nil {
		return m, nil, fmt.Errorf("not a backup archive: %w", err)
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, nil, err
		}
		if h.Size > 4<<30 || strings.Contains(h.Name, "..") || strings.HasPrefix(h.Name, "/") {
			return m, nil, fmt.Errorf("refusing suspicious archive entry %q", h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return m, nil, err
		}
		files[h.Name] = b
	}
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		return m, nil, errors.New("backup manifest missing or invalid")
	}
	if m.Schema > SchemaVersion {
		return m, nil, fmt.Errorf("backup has schema v%d; this binary supports up to v%d", m.Schema, SchemaVersion)
	}
	if _, ok := files["snapshot.json"]; !ok {
		return m, nil, errors.New("backup has no snapshot.json")
	}
	return m, files, nil
}

// BackupToDir writes a timestamped archive into dir and prunes old ones.
func (c *Core) BackupToDir(dir, version, reason string, keep int, extra map[string][]byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("iridium-%s-%s.tar.gz", time.Now().UTC().Format("20060102-150405"), reason)
	tmp := filepath.Join(dir, "."+name+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if err := WriteBackup(c.DB, f, version, c.Cfg.PKIHost, extra); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	final := filepath.Join(dir, name)
	if err := os.Rename(tmp, final); err != nil {
		return "", err
	}
	if keep > 0 {
		pruneBackups(dir, reason, keep)
	}
	c.Audit(Actor{Type: "system", Name: "backup"}, "backup.create", "backup", name, "success", map[string]any{"reason": reason})
	return final, nil
}

func pruneBackups(dir, reason string, keep int) {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "iridium-") && strings.HasSuffix(e.Name(), "-"+reason+".tar.gz") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}
