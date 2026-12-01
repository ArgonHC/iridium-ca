package core

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// Permissions.
const (
	PermSystem = "system" // tenants, global settings, unseal
	PermUsers  = "users"
	PermCAs    = "cas"
	PermPolicy = "policy" // profiles, ACME provisioners, EAB keys, notifications
	PermIssue  = "issue"
	PermKeygen = "keygen"
	PermRevoke = "revoke"
	PermView   = "view"
	PermAudit  = "audit"
)

// Can reports whether a may use perm inside tenantID.
func (c *Core) Can(a Actor, perm, tenantID string) bool {
	switch a.Type {
	case "system", "cli":
		return true
	case "acme":
		return a.TenantID == tenantID && (perm == PermIssue || perm == PermRevoke || perm == PermView)
	}
	if a.Role == RoleSuperAdmin {
		return true
	}
	if a.TenantID == "" || a.TenantID != tenantID {
		return false
	}
	switch a.Role {
	case RoleTenantAdmin:
		return perm != PermSystem
	case RoleOperator:
		switch perm {
		case PermIssue, PermView, PermAudit:
			return true
		case PermKeygen, PermRevoke:
			t, err := c.Tenant(tenantID)
			if err != nil {
				return false
			}
			if perm == PermKeygen {
				return t.OperatorCanKeygen
			}
			return t.OperatorCanRevoke
		}
	case RoleAuditor:
		return perm == PermView || perm == PermAudit
	}
	return false
}

func (c *Core) require(a Actor, perm, tenantID string) error {
	if !c.Can(a, perm, tenantID) {
		c.Audit(a, "access.denied", "permission", perm, "denied", map[string]any{"tenant": tenantID})
		return ErrForbidden
	}
	return nil
}

// Tenant loads a tenant.
func (c *Core) Tenant(id string) (Tenant, error) {
	var t Tenant
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tTenants, id, &t); return nil })
	if !ok {
		return t, ErrNotFound
	}
	return t, nil
}

// TenantBySlug loads a tenant by slug.
func (c *Core) TenantBySlug(slug string) (Tenant, error) {
	var out []Tenant
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Tenant](tx, tTenants, func(t *Tenant) bool { return t.Slug == slug })
		return nil
	})
	if len(out) == 0 {
		return Tenant{}, ErrNotFound
	}
	return out[0], nil
}

// Tenants lists the tenants visible to a.
func (c *Core) Tenants(a Actor) []Tenant {
	var out []Tenant
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Tenant](tx, tTenants, func(t *Tenant) bool {
			return a.Role == RoleSuperAdmin || a.Type == "system" || a.Type == "cli" || t.ID == a.TenantID
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == SystemTenantID {
			return true
		}
		if out[j].ID == SystemTenantID {
			return false
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// TenantInput creates or updates a tenant.
type TenantInput struct {
	Slug              string
	Name              string
	RootMode          string
	AllowedDomains    []string
	AllowedIPRanges   []string
	MFAForAll         bool
	OperatorCanRevoke bool
	OperatorCanKeygen bool
	Suspended         bool
	DefaultSubject    *pki.SubjectFields // nil = keep
}

func cleanDomains(in []string) ([]string, error) {
	var out []string
	for _, d := range in {
		d = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(d)), ".")
		if d == "" {
			continue
		}
		n, err := pki.NormalizeDNSName(d)
		if err != nil || strings.HasPrefix(n, "*") {
			return nil, fmt.Errorf("invalid domain %q", d)
		}
		out = append(out, n)
	}
	return out, nil
}

func cleanCIDRs(in []string) ([]string, error) {
	var out []string
	for _, r := range in {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		_, nw, err := net.ParseCIDR(r)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", r)
		}
		out = append(out, nw.String())
	}
	return out, nil
}

// CreateTenant adds a tenant (super admin, unsealed).
func (c *Core) CreateTenant(a Actor, in TenantInput) (Tenant, error) {
	if err := c.require(a, PermSystem, ""); err != nil {
		return Tenant{}, err
	}
	in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	if err := validSlug(in.Slug); err != nil {
		return Tenant{}, fmt.Errorf("tenant slug: %w", err)
	}
	if strings.TrimSpace(in.Name) == "" {
		return Tenant{}, errors.New("tenant name is required")
	}
	if in.RootMode != "shared" && in.RootMode != "dedicated" {
		return Tenant{}, errors.New("root mode must be shared or dedicated")
	}
	doms, err := cleanDomains(in.AllowedDomains)
	if err != nil {
		return Tenant{}, err
	}
	ips, err := cleanCIDRs(in.AllowedIPRanges)
	if err != nil {
		return Tenant{}, err
	}
	if in.RootMode == "shared" && len(doms) == 0 {
		return Tenant{}, errors.New("tenants that share a root need at least one allowed domain (it becomes a name constraint)")
	}
	if _, err := c.TenantBySlug(in.Slug); err == nil {
		return Tenant{}, errors.New("a tenant with this slug already exists")
	}
	if !c.Keys.Unsealed() {
		return Tenant{}, ErrSealed
	}
	t := Tenant{ID: newID(), Slug: in.Slug, Name: strings.TrimSpace(in.Name), Status: "active", RootMode: in.RootMode,
		AllowedDomains: doms, AllowedIPRanges: ips, MFAForAll: in.MFAForAll, OperatorCanRevoke: in.OperatorCanRevoke,
		OperatorCanKeygen: in.OperatorCanKeygen, Created: c.Now().UTC()}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tTenants, t.ID, t); err != nil {
			return err
		}
		return c.auditTx(tx, a, "tenant.create", "tenant", t.ID, "success", map[string]any{"tenant": t.ID, "slug": t.Slug, "root_mode": t.RootMode})
	})
	if err != nil {
		return t, err
	}
	return t, c.ensureTenantKey(t.ID)
}

// UpdateTenant changes tenant settings. Changing allowed domains of a tenant
// with name-constrained CAs requires re-issuing those CAs.
func (c *Core) UpdateTenant(a Actor, id string, in TenantInput) error {
	if err := c.require(a, PermUsers, id); err != nil {
		return err
	}
	doms, err := cleanDomains(in.AllowedDomains)
	if err != nil {
		return err
	}
	ips, err := cleanCIDRs(in.AllowedIPRanges)
	if err != nil {
		return err
	}
	return c.DB.Update(func(tx *store.Tx) error {
		var t Tenant
		if ok, _ := tx.Get(tTenants, id, &t); !ok {
			return ErrNotFound
		}
		before := t
		if a.Role == RoleSuperAdmin {
			if strings.TrimSpace(in.Name) != "" {
				t.Name = strings.TrimSpace(in.Name)
			}
			t.AllowedDomains, t.AllowedIPRanges = doms, ips
			if id != SystemTenantID {
				t.Status = "active"
				if in.Suspended {
					t.Status = "suspended"
				}
			}
		}
		t.MFAForAll, t.OperatorCanRevoke, t.OperatorCanKeygen = in.MFAForAll, in.OperatorCanRevoke, in.OperatorCanKeygen
		if in.DefaultSubject != nil {
			if err := in.DefaultSubject.Validate(); err != nil {
				return err
			}
			t.DefaultSubject = in.DefaultSubject.Clean()
		}
		if err := tx.Put(tTenants, id, t); err != nil {
			return err
		}
		return c.auditTx(tx, a, "tenant.update", "tenant", id, "success", map[string]any{"tenant": id,
			"before": fmt.Sprintf("%+v", before), "after": fmt.Sprintf("%+v", t)})
	})
}

// Users lists users of a tenant ("" = super admins; "*" = all for super admins).
func (c *Core) Users(a Actor, tenantID string) ([]User, error) {
	if tenantID == "*" || tenantID == "" {
		if a.Role != RoleSuperAdmin {
			return nil, ErrForbidden
		}
	} else if err := c.require(a, PermUsers, tenantID); err != nil {
		return nil, err
	}
	var out []User
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[User](tx, tUsers, func(u *User) bool { return tenantID == "*" || u.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// User loads a user by id.
func (c *Core) User(id string) (User, error) {
	var u User
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tUsers, id, &u); return nil })
	if !ok {
		return u, ErrNotFound
	}
	return u, nil
}

// UserByName loads a user by username (case-insensitive).
func (c *Core) UserByName(name string) (User, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	var out []User
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[User](tx, tUsers, func(u *User) bool { return u.Username == name })
		return nil
	})
	if len(out) == 0 {
		return User{}, ErrNotFound
	}
	return out[0], nil
}

// UserInput creates a user.
type UserInput struct {
	TenantID string
	Username string
	Email    string
	Role     string
	Password string
}

// CreateUser adds a user with a temporary password that must be changed.
func (c *Core) CreateUser(a Actor, in UserInput) (User, error) {
	if in.Role == RoleSuperAdmin {
		if a.Role != RoleSuperAdmin && a.Type != "cli" {
			return User{}, ErrForbidden
		}
		in.TenantID = ""
	} else {
		if in.TenantID == "" {
			return User{}, errors.New("tenant users need a tenant")
		}
		if err := c.require(a, PermUsers, in.TenantID); err != nil {
			return User{}, err
		}
		if _, err := c.Tenant(in.TenantID); err != nil {
			return User{}, err
		}
		if in.Role != RoleTenantAdmin && in.Role != RoleOperator && in.Role != RoleAuditor {
			return User{}, errors.New("unknown role")
		}
	}
	if err := validUsername(in.Username); err != nil {
		return User{}, err
	}
	if _, err := c.UserByName(in.Username); err == nil {
		return User{}, errors.New("username already taken")
	}
	if err := auth.CheckPasswordPolicy(in.Password, in.Username); err != nil {
		return User{}, err
	}
	h, err := auth.HashPassword(in.Password)
	if err != nil {
		return User{}, err
	}
	now := c.Now().UTC()
	u := User{ID: newID(), TenantID: in.TenantID, Username: strings.ToLower(in.Username), Email: strings.TrimSpace(in.Email),
		Role: in.Role, PasswordHash: h, Status: "active", MustChangePassword: a.Type != "cli", Created: now, PasswordChanged: now}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tUsers, u.ID, u); err != nil {
			return err
		}
		return c.auditTx(tx, a, "user.create", "user", u.ID, "success", map[string]any{"tenant": u.TenantID, "username": u.Username, "role": u.Role})
	})
	return u, err
}

// UserAdminAction changes another user: role, disable/enable, reset password or 2FA.
func (c *Core) UserAdminAction(a Actor, userID, action, value string) error {
	u, err := c.User(userID)
	if err != nil {
		return err
	}
	if u.Role == RoleSuperAdmin || u.TenantID == "" {
		if a.Role != RoleSuperAdmin && a.Type != "cli" {
			return ErrForbidden
		}
	} else if err := c.require(a, PermUsers, u.TenantID); err != nil {
		return err
	}
	if u.ID == a.ID && (action == "disable" || action == "role") {
		return errors.New("you cannot disable yourself or change your own role")
	}
	switch action {
	case "role":
		if u.Role == RoleSuperAdmin || (value != RoleTenantAdmin && value != RoleOperator && value != RoleAuditor) {
			return errors.New("invalid role change")
		}
		u.Role = value
	case "disable":
		u.Status = "disabled"
	case "enable":
		u.Status, u.FailedLogins, u.LockedUntil = "active", 0, time.Time{}
	case "reset-password":
		if err := auth.CheckPasswordPolicy(value, u.Username); err != nil {
			return err
		}
		if u.PasswordHash, err = auth.HashPassword(value); err != nil {
			return err
		}
		u.MustChangePassword, u.PasswordChanged, u.FailedLogins, u.LockedUntil = a.Type != "cli", c.Now().UTC(), 0, time.Time{}
	case "reset-2fa":
		u.TOTPEnabled, u.TOTPSecretEnc, u.RecoveryHashes, u.TOTPLastStep = false, nil, nil, 0
	default:
		return errors.New("unknown action")
	}
	return c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tUsers, u.ID, u); err != nil {
			return err
		}
		return c.auditTx(tx, a, "user."+action, "user", u.ID, "success", map[string]any{"tenant": u.TenantID, "username": u.Username})
	})
}

// ErrLocked is returned while an account is temporarily locked.
var ErrLocked = errors.New("too many failed attempts; try again later")

// Authenticate checks username and password. It applies exponential back-off
// after five failures instead of a permanent lockout.
func (c *Core) Authenticate(username, password, ip string) (User, error) {
	u, err := c.UserByName(username)
	if err != nil {
		auth.DummyVerify()
		c.Audit(Actor{Type: "user", Name: username, IP: ip}, "auth.login", "user", "", "failure", map[string]any{"reason": "unknown user"})
		return User{}, errors.New("invalid username or password")
	}
	now := c.Now()
	if now.Before(u.LockedUntil) {
		return User{}, ErrLocked
	}
	ok, rehash := auth.VerifyPassword(u.PasswordHash, password)
	actor := Actor{Type: "user", ID: u.ID, Name: u.Username, TenantID: u.TenantID, Role: u.Role, IP: ip}
	if !ok || u.Status != "active" {
		c.DB.Update(func(tx *store.Tx) error {
			var cur User
			tx.Get(tUsers, u.ID, &cur)
			cur.FailedLogins++
			if cur.FailedLogins >= 5 {
				d := time.Minute << min(cur.FailedLogins-5, 6)
				cur.LockedUntil = now.Add(d)
			}
			tx.Put(tUsers, u.ID, cur)
			return c.auditTx(tx, actor, "auth.login", "user", u.ID, "failure", map[string]any{"tenant": u.TenantID, "failed_logins": cur.FailedLogins})
		})
		return User{}, errors.New("invalid username or password")
	}
	if u.TenantID != "" {
		if t, err := c.Tenant(u.TenantID); err != nil || t.Status != "active" {
			return User{}, errors.New("this tenant is suspended")
		}
	}
	if rehash {
		if h, err := auth.HashPassword(password); err == nil {
			u.PasswordHash = h
		}
	}
	u.FailedLogins, u.LockedUntil = 0, time.Time{}
	c.DB.Update(func(tx *store.Tx) error { return tx.Put(tUsers, u.ID, u) })
	return u, nil
}

// MFARequired reports whether u must use a second factor.
func (c *Core) MFARequired(u User) bool {
	if u.Role == RoleSuperAdmin || u.Role == RoleTenantAdmin {
		return true
	}
	t, err := c.Tenant(u.TenantID)
	return err != nil || t.MFAForAll
}

// CompleteLogin records a successful login (after the second factor).
func (c *Core) CompleteLogin(u User, ip string, method string) {
	c.DB.Update(func(tx *store.Tx) error {
		var cur User
		tx.Get(tUsers, u.ID, &cur)
		cur.LastLogin = c.Now().UTC()
		tx.Put(tUsers, u.ID, cur)
		return c.auditTx(tx, Actor{Type: "user", ID: u.ID, Name: u.Username, TenantID: u.TenantID, Role: u.Role, IP: ip},
			"auth.login", "user", u.ID, "success", map[string]any{"tenant": u.TenantID, "mfa": method})
	})
}

// VerifySecondFactor accepts a TOTP code or an unused recovery code.
func (c *Core) VerifySecondFactor(userID, code, ip string) (string, error) {
	var method string
	err := c.DB.Update(func(tx *store.Tx) error {
		var u User
		if ok, _ := tx.Get(tUsers, userID, &u); !ok {
			return ErrNotFound
		}
		if !u.TOTPEnabled {
			return errors.New("two-factor authentication is not set up")
		}
		code = strings.TrimSpace(code)
		if len(code) == 6 {
			secret, err := c.OpenAppSecret(u.TOTPSecretEnc, "totp|"+u.ID)
			if err != nil {
				return err
			}
			if step, ok := auth.VerifyTOTP(string(secret), code, c.Now(), u.TOTPLastStep); ok {
				u.TOTPLastStep = step
				method = "totp"
				return tx.Put(tUsers, u.ID, u)
			}
		} else {
			h := auth.HashRecoveryCode(code)
			for i, rh := range u.RecoveryHashes {
				if rh == h {
					u.RecoveryHashes = append(u.RecoveryHashes[:i], u.RecoveryHashes[i+1:]...)
					method = "recovery-code"
					if err := tx.Put(tUsers, u.ID, u); err != nil {
						return err
					}
					return c.auditTx(tx, Actor{Type: "user", ID: u.ID, Name: u.Username, TenantID: u.TenantID, IP: ip},
						"auth.recovery_code_used", "user", u.ID, "success", map[string]any{"tenant": u.TenantID, "remaining": len(u.RecoveryHashes)})
				}
			}
		}
		u.FailedLogins++
		if u.FailedLogins >= 5 {
			u.LockedUntil = c.Now().Add(time.Minute << min(u.FailedLogins-5, 6))
		}
		tx.Put(tUsers, u.ID, u)
		return errors.New("invalid code")
	})
	if err != nil && err.Error() == "invalid code" {
		c.Audit(Actor{Type: "user", ID: userID, IP: ip}, "auth.mfa", "user", userID, "failure", nil)
	}
	return method, err
}

// EnableTOTP stores a verified TOTP secret and returns fresh recovery codes.
func (c *Core) EnableTOTP(a Actor, userID, secret, code string) ([]string, error) {
	if a.ID != userID {
		return nil, ErrForbidden
	}
	if _, ok := auth.VerifyTOTP(secret, code, c.Now(), 0); !ok {
		return nil, errors.New("the code does not match; check the time on your device")
	}
	enc, err := c.AppSecret([]byte(secret), "totp|"+userID)
	if err != nil {
		return nil, err
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	err = c.DB.Update(func(tx *store.Tx) error {
		var u User
		if ok, _ := tx.Get(tUsers, userID, &u); !ok {
			return ErrNotFound
		}
		u.TOTPSecretEnc, u.TOTPEnabled, u.RecoveryHashes, u.TOTPLastStep = enc, true, hashes, c.Now().Unix()/30
		if err := tx.Put(tUsers, u.ID, u); err != nil {
			return err
		}
		return c.auditTx(tx, a, "auth.totp_enabled", "user", u.ID, "success", map[string]any{"tenant": u.TenantID})
	})
	return codes, err
}

// ChangePassword lets a user change their own password.
func (c *Core) ChangePassword(a Actor, oldPw, newPw string) error {
	u, err := c.User(a.ID)
	if err != nil {
		return err
	}
	if ok, _ := auth.VerifyPassword(u.PasswordHash, oldPw); !ok {
		return errors.New("current password is wrong")
	}
	if oldPw == newPw {
		return errors.New("the new password must differ from the current one")
	}
	if err := auth.CheckPasswordPolicy(newPw, u.Username); err != nil {
		return err
	}
	h, err := auth.HashPassword(newPw)
	if err != nil {
		return err
	}
	return c.DB.Update(func(tx *store.Tx) error {
		tx.Get(tUsers, u.ID, &u)
		u.PasswordHash, u.MustChangePassword, u.PasswordChanged = h, false, c.Now().UTC()
		if err := tx.Put(tUsers, u.ID, u); err != nil {
			return err
		}
		return c.auditTx(tx, a, "user.password_changed", "user", u.ID, "success", map[string]any{"tenant": u.TenantID})
	})
}

// CheckPassword verifies a user's password (step-up re-authentication).
func (c *Core) CheckPassword(userID, pw string) bool {
	u, err := c.User(userID)
	if err != nil {
		return false
	}
	ok, _ := auth.VerifyPassword(u.PasswordHash, pw)
	return ok
}
