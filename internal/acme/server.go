package acme

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// Server serves the ACME protocol.
type Server struct {
	*Service
	Log       *slog.Logger
	Validator *Validator
	nonces    *nonceStore
	orderRate *auth.Limiter
	acctRate  *auth.Limiter
	mu        sync.Mutex // serialises state transitions of orders/authz
}

// NewServer creates the protocol server.
func NewServer(svc *Service, v *Validator, log *slog.Logger) *Server {
	return &Server{Service: svc, Log: log, Validator: v, nonces: newNonceStore(),
		orderRate: auth.NewLimiter(50, time.Hour), acctRate: auth.NewLimiter(10, time.Hour)}
}

type nonceStore struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func newNonceStore() *nonceStore { return &nonceStore{m: map[string]time.Time{}} }

func (n *nonceStore) issue() string {
	t := randToken(16)
	n.mu.Lock()
	if len(n.m) > 100_000 {
		now := time.Now()
		for k, exp := range n.m {
			if now.After(exp) {
				delete(n.m, k)
			}
		}
		if len(n.m) > 100_000 {
			n.m = map[string]time.Time{}
		}
	}
	n.m[t] = time.Now().Add(time.Hour)
	n.mu.Unlock()
	return t
}

func (n *nonceStore) consume(t string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.m[t]
	delete(n.m, t)
	return ok && time.Now().Before(exp)
}

// Handler returns the HTTP handler for the ACME listener.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	p := "/acme/{tenant}/{prov}/"
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET "+p+"directory", s.wrap(s.directory))
	mux.HandleFunc("HEAD "+p+"new-nonce", s.wrap(s.newNonce))
	mux.HandleFunc("GET "+p+"new-nonce", s.wrap(s.newNonce))
	mux.HandleFunc("POST "+p+"new-account", s.wrap(s.newAccount))
	mux.HandleFunc("POST "+p+"new-order", s.wrap(s.newOrder))
	mux.HandleFunc("POST "+p+"revoke-cert", s.wrap(s.revokeCert))
	mux.HandleFunc("POST "+p+"key-change", s.wrap(s.keyChange))
	mux.HandleFunc("POST "+p+"account/{id}", s.wrap(s.account))
	mux.HandleFunc("POST "+p+"account/{id}/orders", s.wrap(s.accountOrders))
	mux.HandleFunc("POST "+p+"order/{id}", s.wrap(s.order))
	mux.HandleFunc("POST "+p+"order/{id}/finalize", s.wrap(s.finalize))
	mux.HandleFunc("POST "+p+"authz/{id}", s.wrap(s.authz))
	mux.HandleFunc("POST "+p+"chal/{id}", s.wrap(s.challenge))
	mux.HandleFunc("POST "+p+"cert/{id}", s.wrap(s.cert))
	mux.HandleFunc("GET "+p+"renewal-info/{id}", s.wrap(s.renewalInfo))
	return mux
}

type reqCtx struct {
	w       http.ResponseWriter
	r       *http.Request
	prov    Provisioner
	tenant  core.Tenant
	base    string
	payload []byte
	account *Account
	jwkPub  crypto.PublicKey
	jwkRaw  json.RawMessage
	header  *jwsHeader
	flat    *jwsFlat
}

func (c *reqCtx) url(parts ...string) string { return c.base + "/" + strings.Join(parts, "/") }

func (c *reqCtx) actor() core.Actor {
	name := "acme"
	id := ""
	if c.account != nil {
		id = c.account.ID
		name = "acme:" + c.prov.Slug + ":" + c.account.ID[:8]
	}
	return core.Actor{Type: "acme", ID: id, Name: name, TenantID: c.prov.TenantID, IP: remoteIP(c.r)}
}

type handlerFunc func(c *reqCtx) (int, any, *Problem)

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// wrap resolves the provisioner, adds the common headers and renders results.
func (s *Server) wrap(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		t, err := s.Core.TenantBySlug(r.PathValue("tenant"))
		var prov Provisioner
		found := false
		if err == nil {
			for _, p := range s.Provisioners(t.ID) {
				if p.Slug == r.PathValue("prov") {
					prov, found = p, true
				}
			}
		}
		if !found || !prov.Enabled || t.Status != "active" {
			writeProblem(w, problem("malformed", "unknown or disabled ACME directory", http.StatusNotFound))
			return
		}
		base := fmt.Sprintf("%s/acme/%s/%s", s.Base, t.Slug, prov.Slug)
		w.Header().Set("Replay-Nonce", s.nonces.issue())
		w.Header().Add("Link", fmt.Sprintf("<%s/directory>;rel=\"index\"", base))
		if len(prov.SourceCIDRs) > 0 && !pki.IPAllowed(net.ParseIP(remoteIP(r)), prov.SourceCIDRs) {
			p := problem("unauthorized", "this ACME directory is not available from your network", http.StatusForbidden)
			recordEvent(prov.ID, DiagEvent{IP: remoteIP(r), Path: r.URL.Path, Type: p.Type, Detail: p.Detail})
			writeProblem(w, p)
			return
		}
		c := &reqCtx{w: w, r: r, prov: prov, tenant: t, base: base}
		if r.Method == http.MethodPost {
			if p := s.authenticate(c); p != nil {
				recordEvent(prov.ID, DiagEvent{IP: remoteIP(r), Path: r.URL.Path, Type: p.Type, Detail: p.Detail})
				writeProblem(w, p)
				return
			}
		}
		status, body, p := h(c)
		if p != nil {
			if p.Status == 0 {
				p.Status = http.StatusBadRequest
			}
			recordEvent(prov.ID, DiagEvent{IP: remoteIP(r), Path: r.URL.Path, Type: p.Type, Detail: p.Detail})
			writeProblem(w, p)
			return
		}
		if b, ok := body.([]byte); ok {
			w.WriteHeader(status)
			w.Write(b)
			return
		}
		if body == nil {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(body)
	}
}

func writeProblem(w http.ResponseWriter, p *Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	if p.Status == 0 {
		p.Status = http.StatusBadRequest
	}
	w.WriteHeader(p.Status)
	json.NewEncoder(w).Encode(p)
}

// authenticate verifies the JWS of a POST request.
func (s *Server) authenticate(c *reqCtx) *Problem {
	ct := c.r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/jose+json") {
		return problem("malformed", "Content-Type must be application/jose+json", http.StatusUnsupportedMediaType)
	}
	body, err := io.ReadAll(io.LimitReader(c.r.Body, 64<<10))
	if err != nil {
		return problem("malformed", "cannot read body", 400)
	}
	f, h, payload, err := parseJWS(body)
	if err != nil {
		return problem("malformed", err.Error(), 400)
	}
	if !slices.Contains([]string{"ES256", "ES384", "RS256", "EdDSA"}, h.Alg) {
		return problem("badSignatureAlgorithm", "use ES256, ES384, RS256 or EdDSA", 400)
	}
	if h.Nonce == "" || !s.nonces.consume(h.Nonce) {
		return problem("badNonce", "invalid or expired nonce", 400)
	}
	expected := s.Base + c.r.URL.Path
	if h.URL != expected {
		return problem("unauthorized", "the JWS url header does not match the request URL", 401)
	}
	if (len(h.JWK) > 0) == (h.Kid != "") {
		return problem("malformed", "exactly one of jwk and kid is required", 400)
	}
	var pub crypto.PublicKey
	if len(h.JWK) > 0 {
		if !strings.HasSuffix(c.r.URL.Path, "/new-account") && !strings.HasSuffix(c.r.URL.Path, "/revoke-cert") {
			return problem("malformed", "this resource requires kid", 400)
		}
		pub, err = parseJWK(h.JWK)
		if err != nil {
			return problem("badPublicKey", err.Error(), 400)
		}
		c.jwkPub, c.jwkRaw = pub, h.JWK
	} else {
		prefix := c.base + "/account/"
		if !strings.HasPrefix(h.Kid, prefix) {
			return problem("accountDoesNotExist", "unknown account", 400)
		}
		var acc Account
		var ok bool
		s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tAcct, strings.TrimPrefix(h.Kid, prefix), &acc); return nil })
		if !ok || acc.ProvID != c.prov.ID {
			return problem("accountDoesNotExist", "unknown account", 400)
		}
		if acc.Status != "valid" {
			return problem("unauthorized", "account is "+acc.Status, 401)
		}
		pub, err = parseJWK(acc.JWK)
		if err != nil {
			return problem("serverInternal", "stored account key unreadable", 500)
		}
		c.account = &acc
	}
	if err := verifyJWS(f, h.Alg, pub); err != nil {
		return problem("malformed", err.Error(), 400)
	}
	c.payload, c.header, c.flat = payload, h, f
	return nil
}

func (s *Server) directory(c *reqCtx) (int, any, *Problem) {
	meta := map[string]any{"externalAccountRequired": c.prov.RequireEAB, "website": s.Core.Cfg.AdminBaseURL}
	return 200, map[string]any{
		"newNonce": c.url("new-nonce"), "newAccount": c.url("new-account"), "newOrder": c.url("new-order"),
		"revokeCert": c.url("revoke-cert"), "keyChange": c.url("key-change"), "renewalInfo": c.url("renewal-info"), "meta": meta,
	}, nil
}

func (s *Server) newNonce(c *reqCtx) (int, any, *Problem) {
	if c.r.Method == http.MethodHead {
		return 200, nil, nil
	}
	return 204, nil, nil
}

func (s *Server) accountJSON(c *reqCtx, a Account) map[string]any {
	return map[string]any{"status": a.Status, "contact": a.Contact, "orders": c.url("account", a.ID, "orders")}
}

func (s *Server) newAccount(c *reqCtx) (int, any, *Problem) {
	var req struct {
		Contact              []string        `json:"contact"`
		TermsOfServiceAgreed bool            `json:"termsOfServiceAgreed"`
		OnlyReturnExisting   bool            `json:"onlyReturnExisting"`
		EAB                  json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(c.payload, &req); err != nil {
		return 0, nil, problem("malformed", "invalid newAccount payload", 400)
	}
	tp, _ := thumbprint(c.jwkPub)
	var existing []Account
	s.Core.DB.View(func(tx *store.Tx) error {
		existing, _ = store.All[Account](tx, tAcct, func(a *Account) bool { return a.ProvID == c.prov.ID && a.Thumbprint == tp })
		return nil
	})
	if len(existing) > 0 {
		c.w.Header().Set("Location", c.url("account", existing[0].ID))
		return 200, s.accountJSON(c, existing[0]), nil
	}
	if req.OnlyReturnExisting {
		return 0, nil, problem("accountDoesNotExist", "no account for this key", 400)
	}
	if !s.acctRate.Allow(remoteIP(c.r)) {
		return 0, nil, problem("rateLimited", "too many new accounts from your address", 429)
	}
	for _, ct := range req.Contact {
		if !strings.HasPrefix(ct, "mailto:") || strings.ContainsAny(ct, ",?") {
			return 0, nil, problem("unsupportedContact", "only single mailto: contacts are supported", 400)
		}
	}
	acc := Account{ID: newID(), TenantID: c.prov.TenantID, ProvID: c.prov.ID, Thumbprint: tp, JWK: c.jwkRaw, Contact: req.Contact,
		Status: "valid", Created: time.Now().UTC()}
	if c.prov.RequireEAB {
		if len(req.EAB) == 0 {
			return 0, nil, problem("externalAccountRequired", "this directory requires External Account Binding", 400)
		}
		var outer jwsFlat
		json.Unmarshal(req.EAB, &outer)
		hb, _ := b64.DecodeString(outer.Protected)
		var h jwsHeader
		json.Unmarshal(hb, &h)
		var e EABKey
		var ok bool
		s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tEAB, h.Kid, &e); return nil })
		if !ok || e.ProvID != c.prov.ID || e.BoundAccount != "" || (!e.Expires.IsZero() && time.Now().After(e.Expires)) {
			s.Core.Audit(c.actor(), "acme.account.create", "acme_account", "", "denied", map[string]any{"tenant": c.prov.TenantID, "reason": "unknown, used or expired EAB key"})
			return 0, nil, problem("unauthorized", "unknown, already used or expired EAB key id", 401)
		}
		key, err := s.Core.OpenAppSecret(e.KeyEnc, "eab|"+e.ID)
		if err != nil {
			return 0, nil, problem("serverInternal", "EAB key unreadable", 500)
		}
		if err := verifyEAB(req.EAB, key, e.ID, c.url("new-account"), c.jwkPub); err != nil {
			s.Core.Audit(c.actor(), "acme.account.create", "acme_account", "", "denied", map[string]any{"tenant": c.prov.TenantID, "reason": err.Error()})
			return 0, nil, problem("unauthorized", err.Error(), 401)
		}
		acc.EABKeyID = e.ID
		e.BoundAccount = acc.ID
		if err := s.Core.DB.Update(func(tx *store.Tx) error {
			if err := tx.Put(tEAB, e.ID, e); err != nil {
				return err
			}
			return tx.Put(tAcct, acc.ID, acc)
		}); err != nil {
			return 0, nil, problem("serverInternal", err.Error(), 500)
		}
	} else if err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tAcct, acc.ID, acc) }); err != nil {
		return 0, nil, problem("serverInternal", err.Error(), 500)
	}
	c.account = &acc
	s.Core.Audit(c.actor(), "acme.account.create", "acme_account", acc.ID, "success", map[string]any{"tenant": acc.TenantID,
		"provisioner": c.prov.Slug, "eab": acc.EABKeyID, "contact": acc.Contact})
	c.w.Header().Set("Location", c.url("account", acc.ID))
	return 201, s.accountJSON(c, acc), nil
}

func (s *Server) account(c *reqCtx) (int, any, *Problem) {
	if c.account.ID != c.r.PathValue("id") {
		return 0, nil, problem("unauthorized", "not your account", 403)
	}
	acc := *c.account
	if len(c.payload) > 0 {
		var req struct {
			Contact []string `json:"contact"`
			Status  string   `json:"status"`
		}
		if err := json.Unmarshal(c.payload, &req); err != nil {
			return 0, nil, problem("malformed", "invalid account update", 400)
		}
		if req.Contact != nil {
			acc.Contact = req.Contact
		}
		if req.Status == "deactivated" {
			acc.Status = "deactivated"
		} else if req.Status != "" {
			return 0, nil, problem("malformed", "only status=deactivated may be requested", 400)
		}
		s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tAcct, acc.ID, acc) })
		s.Core.Audit(c.actor(), "acme.account.update", "acme_account", acc.ID, "success", map[string]any{"tenant": acc.TenantID, "status": acc.Status})
	}
	return 200, s.accountJSON(c, acc), nil
}

func (s *Server) accountOrders(c *reqCtx) (int, any, *Problem) {
	if c.account.ID != c.r.PathValue("id") {
		return 0, nil, problem("unauthorized", "not your account", 403)
	}
	var urls []string
	s.Core.DB.View(func(tx *store.Tx) error {
		orders, _ := store.All[Order](tx, tOrder, func(o *Order) bool {
			return o.AccountID == c.account.ID && (o.Status == "pending" || o.Status == "ready" || o.Status == "processing")
		})
		for _, o := range orders {
			urls = append(urls, c.url("order", o.ID))
		}
		return nil
	})
	if urls == nil {
		urls = []string{}
	}
	return 200, map[string]any{"orders": urls}, nil
}

// checkIdentifier normalises an identifier and applies the policies.
func (s *Server) checkIdentifier(c *reqCtx, id Identifier) (Identifier, bool, *Problem) {
	switch id.Type {
	case "dns":
		n, err := pki.NormalizeDNSName(id.Value)
		if err != nil {
			return id, false, problem("rejectedIdentifier", err.Error(), 400)
		}
		wild := strings.HasPrefix(n, "*.")
		if wild && !slices.Contains(c.prov.Challenges, "dns-01") {
			return id, false, problem("rejectedIdentifier", "wildcards need dns-01, which this directory does not offer", 400)
		}
		np := c.tenant.NamePolicy()
		if !np.Empty() && !pki.DomainAllowed(n, np.AllowedDomains) {
			return id, false, problem("rejectedIdentifier", n+" is outside the tenant's allowed domains", 400)
		}
		if len(c.prov.AllowedDomains) > 0 && !pki.DomainAllowed(n, c.prov.AllowedDomains) {
			return id, false, problem("rejectedIdentifier", n+" is not allowed by this ACME directory", 400)
		}
		return Identifier{Type: "dns", Value: n}, wild, nil
	case "ip":
		ip := net.ParseIP(id.Value)
		if ip == nil || !c.prov.AllowIP {
			return id, false, problem("rejectedIdentifier", "IP identifiers are not allowed here", 400)
		}
		np := c.tenant.NamePolicy()
		if !np.Empty() && !pki.IPAllowed(ip, np.AllowedIPRanges) {
			return id, false, problem("rejectedIdentifier", ip.String()+" is outside the tenant's IP ranges", 400)
		}
		return Identifier{Type: "ip", Value: ip.String()}, false, nil
	}
	return id, false, problem("unsupportedIdentifier", "identifier type "+id.Type+" is not supported", 400)
}

func (s *Server) newOrder(c *reqCtx) (int, any, *Problem) {
	var req struct {
		Identifiers []Identifier `json:"identifiers"`
		NotBefore   string       `json:"notBefore"`
		NotAfter    string       `json:"notAfter"`
		Replaces    string       `json:"replaces"`
	}
	if err := json.Unmarshal(c.payload, &req); err != nil || len(req.Identifiers) == 0 {
		return 0, nil, problem("malformed", "newOrder needs identifiers", 400)
	}
	if req.NotBefore != "" || req.NotAfter != "" {
		return 0, nil, problem("malformed", "notBefore/notAfter are not supported; validity comes from the provisioner", 400)
	}
	if len(req.Identifiers) > pki.MaxSANs {
		return 0, nil, problem("rejectedIdentifier", "too many identifiers", 400)
	}
	if !s.orderRate.Allow(c.account.ID) {
		return 0, nil, problem("rateLimited", "order rate limit reached (50 per hour)", 429)
	}
	if !s.Core.Keys.Unsealed() {
		return 0, nil, problem("serverInternal", "the CA is sealed; try again later", 503)
	}
	var replaces string
	if req.Replaces != "" {
		old, p := s.lookupARI(c, req.Replaces)
		if p != nil {
			return 0, nil, p
		}
		if old.ACMEAccountID != "" && old.ACMEAccountID != c.account.ID {
			return 0, nil, problem("unauthorized", "the replaced certificate belongs to another account", 403)
		}
		replaces = old.ID
	}
	now := time.Now().UTC()
	order := Order{ID: newID(), TenantID: c.prov.TenantID, ProvID: c.prov.ID, AccountID: c.account.ID, Status: "pending",
		Expires: now.Add(24 * time.Hour), Created: now, Replaces: replaces}
	seen := map[string]bool{}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.Core.DB.Update(func(tx *store.Tx) error {
		allValid := true
		for _, raw := range req.Identifiers {
			id, wild, p := s.checkIdentifier(c, raw)
			if p != nil {
				return p
			}
			if seen[id.Type+id.Value] {
				continue
			}
			seen[id.Type+id.Value] = true
			order.Identifiers = append(order.Identifiers, id)
			base := id
			if wild {
				base.Value = strings.TrimPrefix(id.Value, "*.")
			}
			reuse, _ := store.All[Authz](tx, tAuthz, func(a *Authz) bool {
				return a.AccountID == c.account.ID && a.Identifier == base && a.Wildcard == wild && a.Status == "valid" && a.Expires.After(now)
			})
			if len(reuse) > 0 {
				order.AuthzIDs = append(order.AuthzIDs, reuse[0].ID)
				continue
			}
			allValid = false
			az := Authz{ID: newID(), TenantID: c.prov.TenantID, ProvID: c.prov.ID, AccountID: c.account.ID, Identifier: base,
				Wildcard: wild, Status: "pending", Expires: now.Add(24 * time.Hour)}
			types := []string{}
			for _, t := range c.prov.Challenges {
				if t == "http-01" && wild {
					continue
				}
				if t == "dns-01" && id.Type == "ip" {
					continue
				}
				types = append(types, t)
			}
			token := randToken(32)
			for _, t := range types {
				ch := Challenge{ID: newID(), AuthzID: az.ID, Type: t, Token: token, Status: "pending"}
				az.ChalIDs = append(az.ChalIDs, ch.ID)
				if err := tx.Put(tChal, ch.ID, ch); err != nil {
					return err
				}
			}
			if err := tx.Put(tAuthz, az.ID, az); err != nil {
				return err
			}
			order.AuthzIDs = append(order.AuthzIDs, az.ID)
		}
		if allValid {
			order.Status = "ready"
		}
		return tx.Put(tOrder, order.ID, order)
	})
	var p *Problem
	if errors.As(err, &p) {
		return 0, nil, p
	}
	if err != nil {
		return 0, nil, problem("serverInternal", err.Error(), 500)
	}
	c.w.Header().Set("Location", c.url("order", order.ID))
	return 201, s.orderJSON(c, order), nil
}

func (s *Server) orderJSON(c *reqCtx, o Order) map[string]any {
	var authz []string
	for _, id := range o.AuthzIDs {
		authz = append(authz, c.url("authz", id))
	}
	m := map[string]any{"status": o.Status, "expires": o.Expires.Format(time.RFC3339), "identifiers": o.Identifiers,
		"authorizations": authz, "finalize": c.url("order", o.ID, "finalize")}
	if o.CertID != "" {
		m["certificate"] = c.url("cert", o.CertID)
	}
	if o.Error != nil {
		m["error"] = o.Error
	}
	return m
}

func (s *Server) loadOrder(c *reqCtx) (Order, *Problem) {
	var o Order
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tOrder, c.r.PathValue("id"), &o); return nil })
	if !ok || o.AccountID != c.account.ID {
		return o, problem("malformed", "order not found", 404)
	}
	return o, nil
}

func (s *Server) order(c *reqCtx) (int, any, *Problem) {
	o, p := s.loadOrder(c)
	if p != nil {
		return 0, nil, p
	}
	return 200, s.orderJSON(c, o), nil
}

func (s *Server) authzJSON(c *reqCtx, a Authz, tx *store.Tx) map[string]any {
	var chals []map[string]any
	for _, id := range a.ChalIDs {
		var ch Challenge
		if ok, _ := tx.Get(tChal, id, &ch); ok {
			chals = append(chals, s.chalJSON(c, ch))
		}
	}
	id := a.Identifier
	m := map[string]any{"status": a.Status, "expires": a.Expires.Format(time.RFC3339), "identifier": id, "challenges": chals}
	if a.Wildcard {
		m["wildcard"] = true
	}
	return m
}

func (s *Server) chalJSON(c *reqCtx, ch Challenge) map[string]any {
	m := map[string]any{"type": ch.Type, "url": c.url("chal", ch.ID), "status": ch.Status, "token": ch.Token}
	if !ch.Validated.IsZero() {
		m["validated"] = ch.Validated.Format(time.RFC3339)
	}
	if ch.Error != nil {
		m["error"] = ch.Error
	}
	return m
}

func (s *Server) authz(c *reqCtx) (int, any, *Problem) {
	var body map[string]any
	var perr *Problem
	err := s.Core.DB.Update(func(tx *store.Tx) error {
		var a Authz
		if ok, _ := tx.Get(tAuthz, c.r.PathValue("id"), &a); !ok || a.AccountID != c.account.ID {
			perr = problem("malformed", "authorization not found", 404)
			return nil
		}
		if len(c.payload) > 0 {
			var req struct {
				Status string `json:"status"`
			}
			json.Unmarshal(c.payload, &req)
			if req.Status == "deactivated" {
				a.Status = "deactivated"
				if err := tx.Put(tAuthz, a.ID, a); err != nil {
					return err
				}
			}
		}
		body = s.authzJSON(c, a, tx)
		return nil
	})
	if perr != nil {
		return 0, nil, perr
	}
	if err != nil {
		return 0, nil, problem("serverInternal", err.Error(), 500)
	}
	return 200, body, nil
}

func (s *Server) challenge(c *reqCtx) (int, any, *Problem) {
	var ch Challenge
	var a Authz
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error {
		if ok, _ = tx.Get(tChal, c.r.PathValue("id"), &ch); ok {
			ok, _ = tx.Get(tAuthz, ch.AuthzID, &a)
		}
		return nil
	})
	if !ok || a.AccountID != c.account.ID {
		return 0, nil, problem("malformed", "challenge not found", 404)
	}
	c.w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"up\"", c.url("authz", a.ID)))
	// An empty payload is POST-as-GET; "{}" asks the server to validate.
	if len(c.payload) > 0 && ch.Status == "pending" && a.Status == "pending" {
		pub, _ := parseJWK(c.account.JWK)
		keyAuth, _ := KeyAuthorization(ch.Token, pub)
		ch.Status = "processing"
		s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tChal, ch.ID, ch) })
		go s.runValidation(c.prov, a, ch, keyAuth, c.actor())
	}
	return 200, s.chalJSON(c, ch), nil
}

func (s *Server) runValidation(prov Provisioner, a Authz, ch Challenge, keyAuth string, actor core.Actor) {
	var err error
	switch ch.Type {
	case "http-01":
		err = s.Validator.HTTP01(a.Identifier.Value, ch.Token, keyAuth)
	case "dns-01":
		err = s.Validator.DNS01(a.Identifier.Value, DNS01Value(keyAuth))
	default:
		err = errors.New("unsupported challenge")
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Core.DB.Update(func(tx *store.Tx) error {
		tx.Get(tChal, ch.ID, &ch)
		tx.Get(tAuthz, a.ID, &a)
		if err != nil {
			ch.Status, ch.Error = "invalid", problem(problemTypeFor(ch.Type, err), err.Error(), 403)
			a.Status = "invalid"
		} else {
			ch.Status, ch.Validated = "valid", now
			a.Status, a.Expires = "valid", now.Add(24*time.Hour)
		}
		tx.Put(tChal, ch.ID, ch)
		tx.Put(tAuthz, a.ID, a)
		orders, _ := store.All[Order](tx, tOrder, func(o *Order) bool { return o.Status == "pending" && slices.Contains(o.AuthzIDs, a.ID) })
		for _, o := range orders {
			if err != nil {
				o.Status, o.Error = "invalid", ch.Error
			} else {
				all := true
				for _, id := range o.AuthzIDs {
					var x Authz
					tx.Get(tAuthz, id, &x)
					if x.Status != "valid" {
						all = false
					}
				}
				if all {
					o.Status = "ready"
				}
			}
			tx.Put(tOrder, o.ID, o)
		}
		return nil
	})
	outcome, detail := "success", ""
	if err != nil {
		outcome, detail = "failure", err.Error()
		recordEvent(prov.ID, DiagEvent{Path: ch.Type + " " + a.Identifier.Value, Type: "urn:ietf:params:acme:error:" + problemTypeFor(ch.Type, err), Detail: detail})
	}
	s.Core.Audit(actor, "acme.challenge.validate", "acme_challenge", ch.ID, outcome, map[string]any{"tenant": prov.TenantID,
		"type": ch.Type, "identifier": a.Identifier.Value, "error": detail})
}

func problemTypeFor(t string, err error) string {
	if t == "dns-01" {
		return "dns"
	}
	if strings.Contains(err.Error(), "connect") || strings.Contains(err.Error(), "dial") {
		return "connection"
	}
	return "incorrectResponse"
}

func (s *Server) finalize(c *reqCtx) (int, any, *Problem) {
	o, p := s.loadOrder(c)
	if p != nil {
		return 0, nil, p
	}
	if o.Status != "ready" {
		return 0, nil, problem("orderNotReady", "order status is "+o.Status, 403)
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(c.payload, &req); err != nil {
		return 0, nil, problem("malformed", "finalize needs a csr", 400)
	}
	der, err := b64.DecodeString(req.CSR)
	if err != nil {
		return 0, nil, problem("badCSR", "csr is not base64url DER", 400)
	}
	csr, err := pki.ParseCSR(der)
	if err != nil {
		return 0, nil, problem("badCSR", err.Error(), 400)
	}
	want := map[string]bool{}
	var names []string
	for _, id := range o.Identifiers {
		want[strings.ToLower(id.Value)] = true
		names = append(names, id.Value)
	}
	got := map[string]bool{}
	for _, n := range pki.CSRSANs(csr) {
		got[strings.ToLower(n)] = true
	}
	if cn := csr.Subject.CommonName; cn != "" {
		if !want[strings.ToLower(cn)] {
			return 0, nil, problem("badCSR", "the CSR common name is not one of the order identifiers", 400)
		}
		got[strings.ToLower(cn)] = true
	}
	if len(got) != len(want) {
		return 0, nil, problem("badCSR", "the CSR names must match the order identifiers exactly", 400)
	}
	for n := range got {
		if !want[n] {
			return 0, nil, problem("badCSR", "unexpected name "+n+" in CSR", 400)
		}
	}
	s.mu.Lock()
	o.Status = "processing"
	s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tOrder, o.ID, o) })
	s.mu.Unlock()
	res, err := s.Core.Issue(c.actor(), core.IssueInput{TenantID: c.prov.TenantID, CAID: c.prov.CAID, ProfileID: c.prov.ProfileID,
		CSR: pki.PEMCSR(der), Names: names, Days: c.prov.ValidityDays, Source: "acme", ACMEAccountID: c.account.ID, RenewedFrom: o.Replaces, SubjectMode: subjectMode(c.prov)})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		o.Status, o.Error = "invalid", problem("badCSR", err.Error(), 400)
		if errors.Is(err, keystore.ErrSealed) {
			o.Status, o.Error = "ready", nil
		}
		s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tOrder, o.ID, o) })
		if errors.Is(err, keystore.ErrSealed) {
			return 0, nil, problem("serverInternal", "the CA is sealed; retry later", 503)
		}
		return 0, nil, problem("badCSR", err.Error(), 400)
	}
	o.Status, o.CertID = "valid", res.Cert.ID
	s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tOrder, o.ID, o) })
	c.w.Header().Set("Location", c.url("order", o.ID))
	return 200, s.orderJSON(c, o), nil
}

func (s *Server) cert(c *reqCtx) (int, any, *Problem) {
	a := core.Actor{Type: "acme", TenantID: c.prov.TenantID}
	rec, err := s.Core.Cert(a, c.r.PathValue("id"))
	if err != nil || rec.ACMEAccountID != c.account.ID {
		return 0, nil, problem("malformed", "certificate not found", 404)
	}
	x, chain, err := s.Core.CertX509(a, rec.ID)
	if err != nil {
		return 0, nil, problem("serverInternal", err.Error(), 500)
	}
	out := pki.PEMCert(x.Raw)
	for _, ca := range chain {
		if string(ca.RawIssuer) == string(ca.RawSubject) {
			continue // the root is not sent
		}
		out = append(out, pki.PEMCert(ca.Raw)...)
	}
	c.w.Header().Set("Content-Type", "application/pem-certificate-chain")
	return 200, out, nil
}

func (s *Server) revokeCert(c *reqCtx) (int, any, *Problem) {
	var req struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason"`
	}
	if err := json.Unmarshal(c.payload, &req); err != nil {
		return 0, nil, problem("malformed", "invalid revokeCert payload", 400)
	}
	der, err := b64.DecodeString(req.Certificate)
	if err != nil {
		return 0, nil, problem("malformed", "certificate is not base64url DER", 400)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		return 0, nil, problem("malformed", "certificate does not parse", 400)
	}
	fp := fmt.Sprintf("%x", pki.CertFingerprint(der))
	a := core.Actor{Type: "acme", TenantID: c.prov.TenantID}
	list, _, _ := s.Core.Certs(a, core.CertFilter{TenantID: c.prov.TenantID, Query: pki.SerialHex(x.SerialNumber), Limit: 10})
	var rec *core.Cert
	for i := range list {
		if list[i].FingerprintSHA256 == fp {
			rec = &list[i]
		}
	}
	if rec == nil {
		return 0, nil, problem("malformed", "certificate was not issued here", 404)
	}
	authorized := false
	if c.account != nil && rec.ACMEAccountID == c.account.ID {
		authorized = true
	}
	if c.jwkPub != nil && pki.SamePublicKey(c.jwkPub, x.PublicKey) {
		authorized = true
	}
	if !authorized {
		return 0, nil, problem("unauthorized", "only the issuing account or the certificate key may revoke", 403)
	}
	reason := 0
	if req.Reason != nil {
		reason = *req.Reason
	}
	if !pki.ValidReason(reason, false) {
		return 0, nil, problem("badRevocationReason", "unsupported reason", 400)
	}
	if rec.Status == core.CertRevoked {
		return 0, nil, problem("alreadyRevoked", "already revoked", 400)
	}
	if err := s.Core.Revoke(c.actor(), rec.ID, reason); err != nil {
		return 0, nil, problem("serverInternal", err.Error(), 500)
	}
	return 200, nil, nil
}

func (s *Server) keyChange(c *reqCtx) (int, any, *Problem) {
	f, h, inner, err := parseJWS(c.payload)
	if err != nil {
		return 0, nil, problem("malformed", "inner JWS: "+err.Error(), 400)
	}
	if h.URL != c.header.URL || len(h.JWK) == 0 || h.Nonce != "" {
		return 0, nil, problem("malformed", "inner JWS must carry jwk, the same url and no nonce", 400)
	}
	newPub, err := parseJWK(h.JWK)
	if err != nil {
		return 0, nil, problem("badPublicKey", err.Error(), 400)
	}
	if err := verifyJWS(f, h.Alg, newPub); err != nil {
		return 0, nil, problem("malformed", "inner signature: "+err.Error(), 400)
	}
	var req struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(inner, &req); err != nil || req.Account != c.header.Kid {
		return 0, nil, problem("malformed", "inner payload must name this account", 400)
	}
	oldPub, err := parseJWK(req.OldKey)
	if err != nil {
		return 0, nil, problem("malformed", "oldKey invalid", 400)
	}
	cur, _ := parseJWK(c.account.JWK)
	t1, _ := thumbprint(oldPub)
	t2, _ := thumbprint(cur)
	if t1 != t2 {
		return 0, nil, problem("malformed", "oldKey does not match the account key", 400)
	}
	nt, _ := thumbprint(newPub)
	var clash []Account
	s.Core.DB.View(func(tx *store.Tx) error {
		clash, _ = store.All[Account](tx, tAcct, func(a *Account) bool { return a.ProvID == c.prov.ID && a.Thumbprint == nt })
		return nil
	})
	if len(clash) > 0 {
		c.w.Header().Set("Location", c.url("account", clash[0].ID))
		return 0, nil, problem("conflict", "the new key is already in use", 409)
	}
	acc := *c.account
	acc.JWK, acc.Thumbprint = h.JWK, nt
	s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tAcct, acc.ID, acc) })
	s.Core.Audit(c.actor(), "acme.account.key_change", "acme_account", acc.ID, "success", map[string]any{"tenant": acc.TenantID})
	return 200, s.accountJSON(c, acc), nil
}
