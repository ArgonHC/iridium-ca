package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

func (c *Core) auditMACKey() []byte { return keystore.SubKey(c.appKey, "audit-mac") }

func entryMAC(key []byte, e AuditEntry) []byte {
	e.MAC = nil
	b, _ := json.Marshal(e)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(nil)
}

func auditKey(seq uint64) string { return fmt.Sprintf("%016d", seq) }

// auditTx appends an entry inside an existing transaction so the audit record
// is committed atomically with the action. If details has a "tenant" key it is
// used as the entry's tenant.
func (c *Core) auditTx(tx *store.Tx, a Actor, action, targetType, targetID, outcome string, details map[string]any) error {
	var head auditHead
	if _, err := tx.Get(tMeta, "audit_head", &head); err != nil {
		return err
	}
	tenant := a.TenantID
	if t, ok := details["tenant"].(string); ok {
		tenant = t
		delete(details, "tenant")
	}
	if len(details) == 0 {
		details = nil
	}
	e := AuditEntry{Seq: head.Seq + 1, Time: c.Now().UTC(), TenantID: tenant, ActorType: a.Type, ActorID: a.ID, ActorName: a.Name,
		IP: a.IP, Action: action, TargetType: targetType, TargetID: targetID, Outcome: outcome, Details: details, PrevMAC: head.MAC}
	e.MAC = entryMAC(c.auditMACKey(), e)
	if err := tx.Put(tAudit, auditKey(e.Seq), e); err != nil {
		return err
	}
	c.Log.Info("audit", "seq", e.Seq, "action", action, "actor", a.Name, "tenant", tenant, "target", targetID, "outcome", outcome)
	return tx.Put(tMeta, "audit_head", auditHead{Seq: e.Seq, MAC: e.MAC})
}

// Audit appends an entry in its own transaction. Failures are logged.
func (c *Core) Audit(a Actor, action, targetType, targetID, outcome string, details map[string]any) {
	if err := c.DB.Update(func(tx *store.Tx) error {
		return c.auditTx(tx, a, action, targetType, targetID, outcome, details)
	}); err != nil {
		c.Log.Error("audit write failed", "action", action, "err", err)
	}
}

// AuditFilter selects audit entries.
type AuditFilter struct {
	TenantID string // empty = all (super admin)
	ActorID  string // restrict to one actor (operators)
	Query    string // substring of action, actor or target
	Offset   int
	Limit    int
}

// AuditList returns matching entries, newest first, and the total count.
func (c *Core) AuditList(a Actor, f AuditFilter) ([]AuditEntry, int, error) {
	if a.Role != RoleSuperAdmin {
		if !c.Can(a, PermAudit, a.TenantID) {
			return nil, 0, ErrForbidden
		}
		f.TenantID = a.TenantID
		if a.Role == RoleOperator {
			f.ActorID = a.ID
		}
	}
	q := strings.ToLower(f.Query)
	var all []AuditEntry
	err := c.DB.View(func(tx *store.Tx) error {
		var err error
		all, err = store.All[AuditEntry](tx, tAudit, func(e *AuditEntry) bool {
			if f.TenantID != "" && e.TenantID != f.TenantID {
				return false
			}
			if f.ActorID != "" && e.ActorID != f.ActorID {
				return false
			}
			if q != "" && !strings.Contains(strings.ToLower(e.Action+" "+e.ActorName+" "+e.TargetID+" "+e.Outcome), q) {
				return false
			}
			return true
		})
		return err
	})
	sort.Slice(all, func(i, j int) bool { return all[i].Seq > all[j].Seq })
	total := len(all)
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Offset > total {
		f.Offset = total
	}
	end := f.Offset + f.Limit
	if end > total {
		end = total
	}
	return all[f.Offset:end], total, err
}

// AuditVerify recomputes the whole hash chain.
func (c *Core) AuditVerify() (uint64, error) {
	return VerifyAuditChain(c.DB, c.appKey)
}

// VerifyAuditChain checks every entry's MAC and link. It works on a
// read-only store.
func VerifyAuditChain(db *store.DB, appKey []byte) (uint64, error) {
	key := keystore.SubKey(appKey, "audit-mac")
	var entries []AuditEntry
	var head auditHead
	db.View(func(tx *store.Tx) error {
		entries, _ = store.All[AuditEntry](tx, tAudit, nil)
		tx.Get(tMeta, "audit_head", &head)
		return nil
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].Seq < entries[j].Seq })
	var prev []byte
	for i, e := range entries {
		if e.Seq != uint64(i+1) {
			return uint64(i), fmt.Errorf("gap in audit log at entry %d (found %d)", i+1, e.Seq)
		}
		if !bytes.Equal(e.PrevMAC, prev) {
			return uint64(i), fmt.Errorf("entry %d does not link to entry %d", e.Seq, e.Seq-1)
		}
		if !hmac.Equal(entryMAC(key, e), e.MAC) {
			return uint64(i), fmt.Errorf("entry %d was modified (MAC mismatch)", e.Seq)
		}
		prev = e.MAC
	}
	if head.Seq != uint64(len(entries)) || !bytes.Equal(head.MAC, prev) {
		return uint64(len(entries)), fmt.Errorf("audit head does not match the last entry (entries removed?)")
	}
	return uint64(len(entries)), nil
}

// AuditCheckpoint signs the current head with an Ed25519 key derived from
// the app key and writes it to the system log, so a copy exists outside the
// data directory (ship journald to a remote syslog for real tamper evidence).
func (c *Core) AuditCheckpoint() {
	var head auditHead
	c.DB.View(func(tx *store.Tx) error { tx.Get(tMeta, "audit_head", &head); return nil })
	priv := ed25519.NewKeyFromSeed(keystore.SubKey(c.appKey, "audit-sign"))
	msg := []byte(fmt.Sprintf("iridium-audit-checkpoint|%d|%x", head.Seq, head.MAC))
	sig := ed25519.Sign(priv, msg)
	c.Log.Info("audit checkpoint", "seq", head.Seq, "mac", fmt.Sprintf("%x", head.MAC),
		"signature", base64.StdEncoding.EncodeToString(sig), "public_key", base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
}
