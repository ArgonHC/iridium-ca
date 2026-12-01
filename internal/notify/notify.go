// Package notify sends expiry and health notifications by e-mail (SMTP) and
// webhooks (generic JSON, ntfy, Gotify, Slack, Discord).
package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

const (
	tChannels = "notify_channels"
	tRules    = "notify_rules"
	tSent     = "notify_sent"
)

// Channel kinds and webhook presets.
var WebhookPresets = []string{"generic", "ntfy", "gotify", "slack", "discord"}

// Events.
var Events = []struct{ ID, Label string }{
	{"cert_expiry", "Certificates expiring"},
	{"ca_expiry", "CA certificates expiring"},
	{"crl_stale", "CRLs close to their next update (offline roots, passphrase-protected roots)"},
	{"sealed", "Iridium is sealed (system tenant only)"},
	{"security", "Security events: failed logins, unseal failures, new super admins, issuance outside ACME"},
	{"endpoint", "Monitored endpoints with problems (outdated, expiring, foreign, unreachable)"},
	{"backup", "Backups missing or remote copies failing (system tenant only)"},
	{"audit_checkpoint", "Signed audit checkpoints, for off-host tamper evidence (system tenant only)"},
	{"system", "New Iridium releases and host security problems (system tenant only)"},
}

// systemOnly lists events available only in the system tenant.
var systemOnly = map[string]bool{"sealed": true, "backup": true, "audit_checkpoint": true, "system": true}

// Channel is a notification target.
type Channel struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Kind      string    `json:"kind"` // email, webhook
	Name      string    `json:"name"`
	Preset    string    `json:"preset"`
	Target    string    `json:"target"` // comma-separated e-mail addresses or a URL
	SecretEnc []byte    `json:"secret_enc,omitempty"`
	Enabled   bool      `json:"enabled"`
	LastError string    `json:"last_error"`
	LastSent  time.Time `json:"last_sent"`
	Created   time.Time `json:"created"`
}

// Rule decides which events go to which channels.
type Rule struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	Name       string    `json:"name"`
	Event      string    `json:"event"`
	Thresholds []int     `json:"thresholds"`
	ChannelIDs []string  `json:"channel_ids"`
	Enabled    bool      `json:"enabled"`
	Created    time.Time `json:"created"`
}

type sentRec struct {
	At time.Time `json:"at"`
}

// Service manages channels and rules and dispatches notifications.
type Service struct {
	Core *core.Core
	Log  *slog.Logger
	HTTP *http.Client
	// started is used for the "sealed" event (once per process start).
	started time.Time
	// Monitor provides endpoint results for the "endpoint" event (optional).
	Monitor EndpointSource
	// BackupDir is checked by the "backup" event.
	BackupDir string
	// System provides update and host check findings for the "system" event (optional).
	System SystemSource
}

// SystemSource reports system-level findings; keys deduplicate them.
type SystemSource interface {
	SystemLines(now time.Time) (lines, keys []string)
}

// EndpointSource is implemented by monitor.Service.
type EndpointSource interface {
	ProblemLines(tenantID string) (lines, keys []string)
}

var thresholdEvent = map[string]bool{"cert_expiry": true, "ca_expiry": true, "crl_stale": true}

// New creates the service.
func New(c *core.Core, log *slog.Logger) *Service {
	return &Service{Core: c, Log: log, started: time.Now(), HTTP: &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }}}
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Channels lists channels of a tenant.
func (s *Service) Channels(tenantID string) []Channel {
	var out []Channel
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Channel](tx, tChannels, func(c *Channel) bool { return c.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Rules lists rules of a tenant.
func (s *Service) Rules(tenantID string) []Rule {
	var out []Rule
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Rule](tx, tRules, func(r *Rule) bool { return r.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// hostAllowed checks a webhook host against the super-admin allowlist.
func hostAllowed(host string, allow []string) bool {
	host = strings.ToLower(host)
	for _, a := range allow {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == host || (strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:])) {
			return true
		}
	}
	return false
}

// SaveChannel validates and stores a channel. An empty secret keeps the old one.
func (s *Service) SaveChannel(a core.Actor, ch Channel, secret string) (Channel, error) {
	if !s.Core.Can(a, core.PermPolicy, ch.TenantID) {
		return ch, core.ErrForbidden
	}
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Target = strings.TrimSpace(ch.Target)
	if ch.Name == "" {
		return ch, errors.New("name is required")
	}
	switch ch.Kind {
	case "email":
		for _, addr := range strings.Split(ch.Target, ",") {
			if _, err := mail.ParseAddress(strings.TrimSpace(addr)); err != nil {
				return ch, fmt.Errorf("invalid e-mail address %q", addr)
			}
		}
		ch.Preset = ""
	case "webhook":
		u, err := url.Parse(ch.Target)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return ch, errors.New("webhook URL must be http(s)://host/...")
		}
		if !hostAllowed(u.Hostname(), s.Core.Settings().WebhookAllowlist) {
			return ch, fmt.Errorf("%s is not on the webhook allowlist (System settings)", u.Hostname())
		}
		if !contains(WebhookPresets, ch.Preset) {
			return ch, errors.New("unknown webhook preset")
		}
	default:
		return ch, errors.New("kind must be email or webhook")
	}
	var old Channel
	if ch.ID != "" {
		s.Core.DB.View(func(tx *store.Tx) error { tx.Get(tChannels, ch.ID, &old); return nil })
		if old.TenantID != ch.TenantID {
			return ch, core.ErrNotFound
		}
		ch.SecretEnc, ch.Created = old.SecretEnc, old.Created
	} else {
		ch.ID, ch.Created = newID(), time.Now().UTC()
	}
	if secret != "" {
		enc, err := s.Core.AppSecret([]byte(secret), "notify|"+ch.ID)
		if err != nil {
			return ch, err
		}
		ch.SecretEnc = enc
	}
	err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tChannels, ch.ID, ch) })
	s.Core.Audit(a, "notify.channel.save", "notify_channel", ch.ID, "success", map[string]any{"tenant": ch.TenantID, "kind": ch.Kind, "name": ch.Name})
	return ch, err
}

// SaveRule stores a rule.
func (s *Service) SaveRule(a core.Actor, r Rule) (Rule, error) {
	if !s.Core.Can(a, core.PermPolicy, r.TenantID) {
		return r, core.ErrForbidden
	}
	valid := false
	for _, e := range Events {
		valid = valid || e.ID == r.Event
	}
	if !valid {
		return r, errors.New("unknown event")
	}
	if systemOnly[r.Event] && r.TenantID != core.SystemTenantID {
		return r, errors.New("this event is only available in the system tenant")
	}
	if len(r.ChannelIDs) == 0 {
		return r, errors.New("choose at least one channel")
	}
	for _, id := range r.ChannelIDs {
		var ch Channel
		var ok bool
		s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tChannels, id, &ch); return nil })
		if !ok || ch.TenantID != r.TenantID {
			return r, errors.New("unknown channel")
		}
	}
	if len(r.Thresholds) == 0 || !thresholdEvent[r.Event] {
		r.Thresholds = []int{30, 14, 7, 1}
		if r.Event == "ca_expiry" {
			r.Thresholds = []int{365, 180, 90, 30}
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(r.Thresholds)))
	if r.Name == "" {
		r.Name = r.Event
	}
	r.ID, r.Created, r.Enabled = newID(), time.Now().UTC(), true
	err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tRules, r.ID, r) })
	s.Core.Audit(a, "notify.rule.save", "notify_rule", r.ID, "success", map[string]any{"tenant": r.TenantID, "event": r.Event, "thresholds": r.Thresholds})
	return r, err
}

// Delete removes a channel or rule of the tenant.
func (s *Service) Delete(a core.Actor, tenantID, kind, id string) error {
	if !s.Core.Can(a, core.PermPolicy, tenantID) {
		return core.ErrForbidden
	}
	table := tRules
	if kind == "channel" {
		table = tChannels
	}
	return s.Core.DB.Update(func(tx *store.Tx) error {
		var probe struct {
			TenantID string `json:"tenant_id"`
		}
		if ok, _ := tx.Get(table, id, &probe); !ok || probe.TenantID != tenantID {
			return core.ErrNotFound
		}
		return tx.Delete(table, id)
	})
}

// Message is one notification.
type Message struct {
	Event  string
	Tenant string
	Title  string
	Lines  []string
	Urgent bool
}

// Test sends a test message through a channel.
func (s *Service) Test(a core.Actor, tenantID, channelID string) error {
	var ch Channel
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tChannels, channelID, &ch); return nil })
	if !ok || ch.TenantID != tenantID || !s.Core.Can(a, core.PermPolicy, tenantID) {
		return core.ErrNotFound
	}
	t, _ := s.Core.Tenant(tenantID)
	err := s.send(ch, Message{Event: "test", Tenant: t.Name, Title: "Iridium test notification", Lines: []string{"This channel works. Sent by " + a.Name + "."}})
	s.record(ch, err)
	return err
}

func (s *Service) record(ch Channel, err error) {
	s.Core.DB.Update(func(tx *store.Tx) error {
		var cur Channel
		if ok, _ := tx.Get(tChannels, ch.ID, &cur); !ok {
			return nil
		}
		if err != nil {
			cur.LastError = err.Error()
		} else {
			cur.LastError, cur.LastSent = "", time.Now().UTC()
		}
		return tx.Put(tChannels, ch.ID, cur)
	})
}

// Run evaluates all rules and sends digests. It is called hourly.
func (s *Service) Run() {
	now := time.Now()
	for _, t := range s.Core.Tenants(core.Actor{Type: "system"}) {
		rules := s.Rules(t.ID)
		perChannel := map[string]*Message{}
		var marks []string
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			lines, keys, urgent := s.evaluate(t, r, now)
			if len(lines) == 0 {
				continue
			}
			for _, cid := range r.ChannelIDs {
				m := perChannel[cid]
				if m == nil {
					m = &Message{Event: "digest", Tenant: t.Name, Title: "Iridium: attention needed in " + t.Name}
					perChannel[cid] = m
				}
				m.Lines = append(m.Lines, lines...)
				m.Urgent = m.Urgent || urgent
				for _, k := range keys {
					marks = append(marks, r.ID+"|"+cid+"|"+k)
				}
			}
		}
		for cid, m := range perChannel {
			var ch Channel
			var ok bool
			s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tChannels, cid, &ch); return nil })
			if !ok || !ch.Enabled {
				continue
			}
			var err error
			for attempt := 0; attempt < 3; attempt++ {
				if err = s.send(ch, *m); err == nil {
					break
				}
				time.Sleep(time.Duration(1<<(2*attempt)) * time.Second)
			}
			s.record(ch, err)
			outcome := "success"
			if err != nil {
				outcome = "failure"
				s.Log.Error("notification failed", "channel", ch.Name, "err", err)
			}
			s.Core.Audit(core.Actor{Type: "system", Name: "notifier"}, "notify.send", "notify_channel", ch.ID, outcome,
				map[string]any{"tenant": t.ID, "items": len(m.Lines)})
			if err != nil {
				// keep the marks for other channels, drop ours so we retry next run
				var kept []string
				for _, k := range marks {
					if !strings.Contains(k, "|"+cid+"|") {
						kept = append(kept, k)
					}
				}
				marks = kept
			}
		}
		if len(marks) > 0 {
			s.Core.DB.Update(func(tx *store.Tx) error {
				for _, k := range marks {
					tx.Put(tSent, k, sentRec{At: now.UTC()})
				}
				return nil
			})
		}
	}
}

// evaluate returns digest lines and dedupe keys (subject|threshold).
func (s *Service) evaluate(t core.Tenant, r Rule, now time.Time) ([]string, []string, bool) {
	var lines, keys []string
	urgent := false
	sent := func(cid, k string) bool {
		var rec sentRec
		var ok bool
		s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tSent, r.ID+"|"+cid+"|"+k, &rec); return nil })
		return ok
	}
	allSent := func(k string) bool {
		for _, cid := range r.ChannelIDs {
			if !sent(cid, k) {
				return false
			}
		}
		return true
	}
	// threshold picks the smallest threshold >= days left
	threshold := func(days int) (int, bool) {
		best, ok := 0, false
		for _, th := range r.Thresholds {
			if days <= th && (!ok || th < best) {
				best, ok = th, true
			}
		}
		return best, ok
	}
	switch r.Event {
	case "cert_expiry":
		max := 0
		for _, th := range r.Thresholds {
			if th > max {
				max = th
			}
		}
		for _, c := range s.Core.ExpiringCerts(t.ID, time.Duration(max)*24*time.Hour) {
			days := int(c.NotAfter.Sub(now).Hours() / 24)
			th, ok := threshold(days)
			key := "cert:" + c.ID + "|" + strconv.Itoa(th)
			if !ok || allSent(key) {
				continue
			}
			lines = append(lines, fmt.Sprintf("Certificate %s expires in %d days (%s)", c.CommonName, days, c.NotAfter.Format("2006-01-02")))
			keys = append(keys, key)
			urgent = urgent || days <= 7
		}
	case "ca_expiry", "crl_stale":
		for _, ca := range s.Core.CAsOf(t.ID) {
			if ca.Status != core.StatusActive {
				continue
			}
			var when time.Time
			label := ""
			if r.Event == "ca_expiry" {
				when, label = ca.NotAfter, "CA certificate "+ca.Name+" expires"
			} else {
				crl, ok := s.Core.LatestCRL(ca.ID)
				if !ok {
					continue
				}
				when, label = crl.NextUpdate, "CRL of "+ca.Name+" must be re-signed before it expires"
			}
			days := int(when.Sub(now).Hours() / 24)
			th, ok := threshold(days)
			key := r.Event + ":" + ca.ID + ":" + when.Format("20060102") + "|" + strconv.Itoa(th)
			if !ok || allSent(key) {
				continue
			}
			lines = append(lines, fmt.Sprintf("%s in %d days (%s)", label, days, when.Format("2006-01-02")))
			keys = append(keys, key)
			urgent = urgent || days <= 7
		}
	case "security":
		l, k, u := s.securityLines(t, r, allSent)
		lines, keys, urgent = append(lines, l...), append(keys, k...), urgent || u
	case "endpoint":
		if s.Monitor != nil {
			l, k := s.Monitor.ProblemLines(t.ID)
			for i := range l {
				if !allSent(k[i]) {
					lines, keys = append(lines, l[i]), append(keys, k[i])
				}
			}
		}
	case "backup":
		day := now.Format("2006-01-02")
		if s.BackupDir != "" {
			if _, at := core.LatestBackup(s.BackupDir); at.IsZero() || now.Sub(at) > 36*time.Hour {
				if k := "backup:local:" + day; !allSent(k) {
					lines, keys = append(lines, "No local backup in the last 36 hours ("+s.BackupDir+")."), append(keys, k)
				}
			}
		}
		if st := s.Core.Settings(); st.RemoteURL != "" {
			rs := s.Core.RemoteBackupStatus()
			if rs.LastSuccess.IsZero() || now.Sub(rs.LastSuccess) > 48*time.Hour {
				msg := "The last remote backup copy is older than 48 hours."
				if rs.LastError != "" {
					msg += " Last error: " + rs.LastError
				}
				if k := "backup:remote:" + day; !allSent(k) {
					lines, keys = append(lines, msg), append(keys, k)
				}
			}
		}
	case "system":
		if s.System != nil {
			l, k := s.System.SystemLines(now)
			for i := range l {
				if !allSent(k[i]) {
					lines, keys = append(lines, l[i]), append(keys, k[i])
				}
			}
		}
	case "sealed":
		if !s.Core.Keys.Unsealed() && now.Sub(s.started) > 10*time.Minute {
			key := "sealed:" + s.started.Format(time.RFC3339) + "|0"
			if !allSent(key) {
				lines = append(lines, "Iridium has been sealed since it started at "+s.started.Format("2006-01-02 15:04")+": ACME and issuance are paused.")
				keys = append(keys, key)
				urgent = true
			}
		}
	}
	return lines, keys, urgent
}

func (s *Service) secret(ch Channel) string {
	if len(ch.SecretEnc) == 0 {
		return ""
	}
	b, err := s.Core.OpenAppSecret(ch.SecretEnc, "notify|"+ch.ID)
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Service) send(ch Channel, m Message) error {
	if ch.Kind == "email" {
		return s.sendMail(ch, m)
	}
	return s.sendWebhook(ch, m)
}

func (s *Service) sendWebhook(ch Channel, m Message) error {
	u, err := url.Parse(ch.Target)
	if err != nil || !hostAllowed(u.Hostname(), s.Core.Settings().WebhookAllowlist) {
		return errors.New("webhook host is no longer on the allowlist")
	}
	text := strings.Join(m.Lines, "\n")
	secret := s.secret(ch)
	var body []byte
	headers := map[string]string{"Content-Type": "application/json"}
	switch ch.Preset {
	case "ntfy":
		body = []byte(text)
		headers = map[string]string{"Content-Type": "text/plain; charset=utf-8", "Title": m.Title, "Tags": "lock,warning", "Priority": "default"}
		if m.Urgent {
			headers["Priority"] = "high"
		}
		if secret != "" {
			headers["Authorization"] = "Bearer " + secret
		}
	case "gotify":
		prio := 5
		if m.Urgent {
			prio = 8
		}
		body, _ = json.Marshal(map[string]any{"title": m.Title, "message": text, "priority": prio})
		if secret != "" {
			headers["X-Gotify-Key"] = secret
		}
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": "*" + m.Title + "*\n" + text})
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": "**" + m.Title + "**\n" + text})
	default:
		body, _ = json.Marshal(map[string]any{"source": "iridium", "event": m.Event, "tenant": m.Tenant, "title": m.Title,
			"items": m.Lines, "urgent": m.Urgent, "time": time.Now().UTC().Format(time.RFC3339)})
		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(body)
			headers["X-Iridium-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
	}
	req, err := http.NewRequest(http.MethodPost, ch.Target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "Iridium-Notifier")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Service) sendMail(ch Channel, m Message) error {
	st := s.Core.Settings()
	if st.SMTPHost == "" || st.SMTPFrom == "" {
		return errors.New("SMTP is not configured (System settings)")
	}
	var to []string
	for _, a := range strings.Split(ch.Target, ",") {
		if a = strings.TrimSpace(a); a != "" {
			to = append(to, a)
		}
	}
	hdr := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nMessage-ID: <%s@iridium>\r\n\r\n",
		st.SMTPFrom, strings.Join(to, ", "), mimeHeader(m.Title), time.Now().Format(time.RFC1123Z), newID())
	body := strings.Join(m.Lines, "\r\n") + "\r\n\r\n-- \r\nIridium on " + s.Core.Cfg.PKIHost + "\r\n"
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	var wrapped strings.Builder
	for len(enc) > 76 {
		wrapped.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	wrapped.WriteString(enc + "\r\n")
	msg := []byte(hdr + wrapped.String())
	addr := net.JoinHostPort(st.SMTPHost, strconv.Itoa(st.SMTPPort))
	tlsCfg := &tls.Config{ServerName: st.SMTPHost, MinVersion: tls.VersionTLS12}
	var c *smtp.Client
	var err error
	if st.SMTPTLS == "implicit" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, tlsCfg)
		if err != nil {
			return err
		}
		c, err = smtp.NewClient(conn, st.SMTPHost)
		if err != nil {
			return err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			return err
		}
		c, err = smtp.NewClient(conn, st.SMTPHost)
		if err != nil {
			return err
		}
		if st.SMTPTLS == "starttls" {
			if ok, _ := c.Extension("STARTTLS"); !ok {
				c.Close()
				return errors.New("the SMTP server does not offer STARTTLS")
			}
			if err := c.StartTLS(tlsCfg); err != nil {
				c.Close()
				return err
			}
		}
	}
	defer c.Close()
	if st.SMTPUser != "" {
		if err = c.Auth(smtp.PlainAuth("", st.SMTPUser, s.Core.SMTPPassword(), st.SMTPHost)); err != nil {
			return err
		}
	}
	if err = c.Mail(addrOnly(st.SMTPFrom)); err != nil {
		return err
	}
	for _, r := range to {
		if err = c.Rcpt(addrOnly(r)); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(msg); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func addrOnly(s string) string {
	if a, err := mail.ParseAddress(s); err == nil {
		return a.Address
	}
	return s
}

func mimeHeader(s string) string {
	for _, r := range s {
		if r > 127 {
			return "=?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
		}
	}
	return s
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// securityLines turns new audit entries into security notifications. The
// position in the audit log is tracked per rule.
func (s *Service) securityLines(t core.Tenant, r Rule, allSent func(string) bool) ([]string, []string, bool) {
	posKey := "secpos|" + r.ID
	var pos struct{ Seq uint64 }
	s.Core.DB.View(func(tx *store.Tx) error { tx.Get(tSent, posKey, &pos); return nil })
	if pos.Seq == 0 {
		// first run: start at the current head, do not replay history
		pos.Seq = s.Core.AuditHeadSeq()
		s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tSent, posKey, pos) })
		return nil, nil, false
	}
	entries := s.Core.AuditSince(pos.Seq, 10000)
	if len(entries) == 0 {
		return nil, nil, false
	}
	var lines, keys []string
	urgent := false
	failed := map[string]int{}
	for _, e := range entries {
		tenant, _ := e.Details["tenant"].(string)
		mine := tenant == t.ID || (t.ID == core.SystemTenantID && tenant == "")
		if !mine {
			continue
		}
		who := e.ActorName
		if e.IP != "" {
			who += " from " + e.IP
		}
		switch {
		case e.Action == "auth.login" && e.Outcome == "failure":
			failed[e.ActorName]++
		case e.Action == "system.unseal" && e.Outcome == "failure":
			lines = append(lines, fmt.Sprintf("Failed unseal attempt by %s at %s", who, e.Time.Local().Format("2006-01-02 15:04")))
			urgent = true
		case e.Action == "user.create" && e.Details["role"] == core.RoleSuperAdmin:
			lines = append(lines, fmt.Sprintf("New super admin %v created by %s", e.Details["username"], who))
			urgent = true
		case e.Action == "user.role":
			lines = append(lines, fmt.Sprintf("Role of %v changed by %s", e.Details["username"], who))
		case e.Action == "user.reset-2fa" || e.Action == "user.reset-password":
			lines = append(lines, fmt.Sprintf("%s for %v by %s", e.Action, e.Details["username"], who))
		case e.Action == "cert.issue" && e.Details["source"] != "acme" && e.Details["source"] != "service":
			lines = append(lines, fmt.Sprintf("Certificate %v issued outside ACME (%v) by %s", e.Details["cn"], e.Details["source"], who))
		case e.Action == "api_token.create":
			lines = append(lines, fmt.Sprintf("API token %q created for %v by %s", e.Details["name"], e.Details["user"], who))
		case e.Action == "ca.create" || e.Action == "ca.revoke" || e.Action == "ca.import_root":
			lines = append(lines, fmt.Sprintf("CA event %s by %s", e.Action, who))
		}
	}
	for user, n := range failed {
		if n >= 5 {
			lines = append(lines, fmt.Sprintf("%d failed logins for %q", n, user))
			urgent = true
		}
	}
	last := entries[len(entries)-1].Seq
	key := fmt.Sprintf("sec:%d-%d", pos.Seq+1, last)
	pos.Seq = last
	s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tSent, posKey, pos) })
	if len(lines) == 0 || allSent(key) {
		return nil, nil, false
	}
	for range lines {
		keys = append(keys, key)
	}
	return lines, keys, urgent
}

// SendCheckpoint delivers a signed audit checkpoint to the channels of
// "audit_checkpoint" rules in the system tenant.
func (s *Service) SendCheckpoint(cp core.Checkpoint) {
	for _, r := range s.Rules(core.SystemTenantID) {
		if !r.Enabled || r.Event != "audit_checkpoint" {
			continue
		}
		for _, cid := range r.ChannelIDs {
			var ch Channel
			var ok bool
			s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tChannels, cid, &ch); return nil })
			if !ok || !ch.Enabled {
				continue
			}
			err := s.send(ch, Message{Event: "audit_checkpoint", Tenant: "System", Title: "Iridium audit checkpoint", Lines: []string{cp.Text()}})
			s.record(ch, err)
		}
	}
}
