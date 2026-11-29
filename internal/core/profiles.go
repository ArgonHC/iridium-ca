package core

import (
	"errors"
	"sort"
	"strings"

	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// Profiles returns built-in profiles plus the latest active version of each
// custom profile of the tenant.
func (c *Core) Profiles(tenantID string) []pki.Profile {
	out := pki.BuiltinProfiles()
	latest := map[string]pki.Profile{}
	c.DB.View(func(tx *store.Tx) error {
		all, _ := store.All[pki.Profile](tx, tProfiles, func(p *pki.Profile) bool { return p.TenantID == tenantID })
		for _, p := range all {
			if cur, ok := latest[p.Slug]; !ok || p.Version > cur.Version {
				latest[p.Slug] = p
			}
		}
		return nil
	})
	var custom []pki.Profile
	for _, p := range latest {
		if p.Status == "active" {
			custom = append(custom, p)
		}
	}
	sort.Slice(custom, func(i, j int) bool { return custom[i].Name < custom[j].Name })
	return append(out, custom...)
}

// Profile returns a profile usable by the tenant (any stored version, so
// existing certificates keep resolving).
func (c *Core) Profile(tenantID, id string) (pki.Profile, error) {
	for _, p := range pki.BuiltinProfiles() {
		if p.ID == id || p.Slug == id {
			return p, nil
		}
	}
	var p pki.Profile
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tProfiles, id, &p); return nil })
	if !ok || p.TenantID != tenantID {
		return p, errors.New("profile not found")
	}
	if p.Status != "active" {
		return p, errors.New("this profile version is no longer active")
	}
	return p, nil
}

// SaveProfile stores a new version of a custom profile.
func (c *Core) SaveProfile(a Actor, tenantID string, p pki.Profile) (pki.Profile, error) {
	if err := c.require(a, PermPolicy, tenantID); err != nil {
		return p, err
	}
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	if err := validSlug(p.Slug); err != nil {
		return p, err
	}
	for _, b := range pki.BuiltinProfiles() {
		if b.Slug == p.Slug {
			return p, errors.New("this slug belongs to a built-in profile")
		}
	}
	p.TenantID, p.Builtin, p.Status, p.ACME = tenantID, false, "active", false
	if err := p.Validate(); err != nil {
		return p, err
	}
	err := c.DB.Update(func(tx *store.Tx) error {
		prev, _ := store.All[pki.Profile](tx, tProfiles, func(x *pki.Profile) bool { return x.TenantID == tenantID && x.Slug == p.Slug })
		p.Version = 1
		for _, x := range prev {
			if x.Version >= p.Version {
				p.Version = x.Version + 1
			}
			if x.Status == "active" {
				x.Status = "superseded"
				tx.Put(tProfiles, x.ID, x)
			}
		}
		p.ID = newID()
		p.Created = c.Now().UTC()
		if err := tx.Put(tProfiles, p.ID, p); err != nil {
			return err
		}
		return c.auditTx(tx, a, "profile.save", "profile", p.ID, "success", map[string]any{"tenant": tenantID, "profile": p.Ref(),
			"usage": p.Usage, "key_types": p.KeyTypes, "max_days": p.MaxDays})
	})
	return p, err
}

// DisableProfile deactivates all versions of a custom profile.
func (c *Core) DisableProfile(a Actor, tenantID, slug string) error {
	if err := c.require(a, PermPolicy, tenantID); err != nil {
		return err
	}
	return c.DB.Update(func(tx *store.Tx) error {
		list, _ := store.All[pki.Profile](tx, tProfiles, func(x *pki.Profile) bool { return x.TenantID == tenantID && x.Slug == slug })
		if len(list) == 0 {
			return ErrNotFound
		}
		for _, x := range list {
			x.Status = "disabled"
			tx.Put(tProfiles, x.ID, x)
		}
		return c.auditTx(tx, a, "profile.disable", "profile", slug, "success", map[string]any{"tenant": tenantID})
	})
}
