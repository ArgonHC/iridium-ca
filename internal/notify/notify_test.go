package notify

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// fakeSMTP accepts one plaintext session and records the DATA.
func fakeSMTP(t *testing.T) (string, int, *strings.Builder, *sync.WaitGroup) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	var data strings.Builder
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := func(s string) { conn.Write([]byte(s + "\r\n")) }
		w("220 fake ESMTP")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					w("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				w("250 fake")
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				w("354 go")
			case strings.HasPrefix(cmd, "QUIT"):
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return h, port, &data, &wg
}

func TestExpiryNotifications(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	cfg.Finalize()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		RootPassphrase: "root passphrase 4567", Topology: core.TopologyTwoTier})
	admin := core.Actor{Type: "cli", Name: "test"}
	ca := c.IssuingCAs(core.SystemTenantID)[0]
	if _, err := c.Issue(admin, core.IssueInput{TenantID: core.SystemTenantID, CAID: ca.ID, ProfileID: "builtin:tls-server", Names: []string{"soon.home.arpa"}, Days: 5}); err != nil {
		t.Fatal(err)
	}
	c.Issue(admin, core.IssueInput{TenantID: core.SystemTenantID, CAID: ca.ID, ProfileID: "builtin:tls-server", Names: []string{"later.home.arpa"}, Days: 200})

	var mu sync.Mutex
	var hits []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m := hmac.New(sha256.New, []byte("hook-secret"))
		m.Write(b)
		if r.Header.Get("X-Iridium-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) {
			t.Errorf("bad webhook signature")
		}
		mu.Lock()
		hits = append(hits, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	host, port, mailData, wg := fakeSMTP(t)
	c.SaveSettings(admin, core.Settings{SMTPHost: host, SMTPPort: port, SMTPFrom: "iridium@home.arpa", SMTPTLS: "none", WebhookAllowlist: []string{"127.0.0.1"}}, "")

	s := New(c, log)
	if _, err := s.SaveChannel(admin, Channel{TenantID: core.SystemTenantID, Kind: "webhook", Name: "evil", Preset: "generic", Target: "http://10.1.2.3/hook", Enabled: true}, ""); err == nil {
		t.Fatal("webhook outside the allowlist accepted")
	}
	wh, err := s.SaveChannel(admin, Channel{TenantID: core.SystemTenantID, Kind: "webhook", Name: "hook", Preset: "generic", Target: hook.URL, Enabled: true}, "hook-secret")
	if err != nil {
		t.Fatal(err)
	}
	em, err := s.SaveChannel(admin, Channel{TenantID: core.SystemTenantID, Kind: "email", Name: "ops", Target: "ops@home.arpa", Enabled: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRule(admin, Rule{TenantID: core.SystemTenantID, Event: "cert_expiry", Thresholds: []int{30, 14, 7}, ChannelIDs: []string{wh.ID, em.ID}}); err != nil {
		t.Fatal(err)
	}
	s.Run()
	wg.Wait()
	mu.Lock()
	if len(hits) != 1 || !strings.Contains(hits[0], "soon.home.arpa") || strings.Contains(hits[0], "later.home.arpa") {
		t.Fatalf("unexpected webhook payloads: %v", hits)
	}
	mu.Unlock()
	if !strings.Contains(mailData.String(), "Subject: Iridium: attention needed") {
		t.Fatalf("mail not sent: %q", mailData.String())
	}
	s.Run() // second run must not resend
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 1 {
		t.Fatalf("duplicate notification sent (%d)", len(hits))
	}
}

func TestSecurityNotifications(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.Finalize()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123", Topology: core.TopologySingleTier})
	admin := core.Actor{Type: "cli", Name: "test", Role: core.RoleSuperAdmin}
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	c.SaveSettings(admin, core.Settings{SMTPPort: 25, SMTPTLS: "none", WebhookAllowlist: []string{"127.0.0.1"}}, "")
	s := New(c, log)
	ch, _ := s.SaveChannel(admin, Channel{TenantID: core.SystemTenantID, Kind: "webhook", Name: "hook", Preset: "generic", Target: hook.URL, Enabled: true}, "")
	if _, err := s.SaveRule(admin, Rule{TenantID: core.SystemTenantID, Event: "security", ChannelIDs: []string{ch.ID}}); err != nil {
		t.Fatal(err)
	}
	s.Run() // first run only records the position
	c.Seal(admin)
	c.Unseal(core.Actor{Type: "user", Name: "mallory", IP: "10.9.9.9"}, "wrong passphrase!!")
	c.CreateUser(admin, core.UserInput{Username: "rescue", Password: "Another-Pass-777!", Role: core.RoleSuperAdmin})
	s.Run()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !strings.Contains(got[0], "Failed unseal attempt by mallory") || !strings.Contains(got[0], "New super admin rescue") {
		t.Fatalf("security digest: %v", got)
	}
	s.Run()
	if len(got) != 1 {
		t.Fatal("security events sent twice")
	}
}
