package web

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/sshca"
)

func (s *Server) sshRoutes(mux *http.ServeMux) {
	a := s.authed
	mux.Handle("GET /ssh", a(s.sshPage))
	mux.Handle("POST /ssh/cas", a(s.sshCreateCA))
	mux.Handle("POST /ssh/sign", a(s.sshSign))
	mux.Handle("GET /ssh/certs/{id}", a(s.sshCertView))
	mux.Handle("GET /ssh/certs/{id}/cert", a(s.sshCertDownload))
	mux.Handle("POST /ssh/certs/{id}/revoke", a(s.sshRevoke))
}

type sshSetup struct {
	Tenant, Repo, Domains string
	HostCA, UserCA        string
}

func (s *Server) sshSetupData(tid string) sshSetup {
	t, _ := s.Core.Tenant(tid)
	st := sshSetup{Tenant: t.Slug, Repo: s.Cfg.RepoBaseURL, Domains: "*"}
	if len(t.AllowedDomains) > 0 {
		var pats []string
		for _, d := range t.AllowedDomains {
			pats = append(pats, "*."+d, d)
		}
		st.Domains = strings.Join(pats, ",")
	}
	for _, ca := range s.Core.SSHCAs(tid) {
		if ca.Status != core.StatusActive {
			continue
		}
		if ca.Kind == "host" && st.HostCA == "" {
			st.HostCA = ca.PublicKey
		}
		if ca.Kind == "user" && st.UserCA == "" {
			st.UserCA = ca.PublicKey
		}
	}
	return st
}

func (s *Server) sshPage(w http.ResponseWriter, r *http.Request) {
	a, tid := s.actor(r), s.tenantID(r)
	certs, err := s.Core.SSHCerts(a, tid)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	now := time.Now()
	var g sshGuide
	cas := s.Core.SSHCAs(tid)
	for i := range cas {
		if cas[i].Status != core.StatusActive {
			continue
		}
		if cas[i].Kind == "user" && g.UserCA == nil {
			g.UserCA = &cas[i]
		}
		if cas[i].Kind == "host" && g.HostCA == nil {
			g.HostCA = &cas[i]
		}
	}
	for _, c := range certs {
		if c.DisplayStatus(now) != "active" {
			continue
		}
		if c.Kind == "user" {
			g.UserCerts++
		} else {
			g.HostCerts++
		}
	}
	s.render(w, r, "ssh", "SSH certificates", "ssh", map[string]any{"CAs": cas, "Certs": certs, "Guide": g,
		"Extensions": sshca.AllUserExtensions, "Setup": s.sshSetupData(tid), "Base": s.Cfg.AdminBaseURL, "Now": now})
}

// sshGuide drives the status shown in the step-by-step guide.
type sshGuide struct {
	UserCA, HostCA       *core.SSHCA
	UserCerts, HostCerts int
}

func (s *Server) sshCertView(w http.ResponseWriter, r *http.Request) {
	c, err := s.Core.SSHCert(s.actor(r), r.PathValue("id"))
	if err != nil || c.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "not found")
		return
	}
	s.render(w, r, "ssh_cert", "SSH certificate", "ssh", sshCertData(c, s.sshSetupData(c.TenantID)))
}

func sshCertData(c core.SSHCert, st sshSetup) map[string]any {
	return map[string]any{"C": c, "Setup": st, "KeyName": sshKeyName(c.KeyType)}
}

func (s *Server) sshCreateCA(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	if _, err := s.Core.CreateSSHCA(s.actor(r), s.tenantID(r), r.PostFormValue("name"), r.PostFormValue("kind")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "SSH CA created. Distribute its public key as described below.")
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

func (s *Server) sshSign(w http.ResponseWriter, r *http.Request) {
	pub := r.PostFormValue("public_key")
	if f, _, err := r.FormFile("public_key_file"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, 16<<10))
		f.Close()
		if len(strings.TrimSpace(string(b))) > 0 {
			pub = string(b)
		}
	}
	in := core.SSHSignInput{TenantID: s.tenantID(r), CAID: r.PostFormValue("ca"), PublicKey: pub, KeyID: r.PostFormValue("key_id"),
		Principals: strings.FieldsFunc(r.PostFormValue("principals"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' }),
		Days:       atoi(r.PostFormValue("days"), 0), Hours: atoi(r.PostFormValue("hours"), 0),
		ForceCommand: r.PostFormValue("force_command"), SourceAddress: r.PostFormValue("source_address")}
	if ca, err := s.Core.SSHCAByID(in.CAID); err == nil && ca.Kind == "user" {
		in.Extensions = r.PostForm["ext"]
		if in.Extensions == nil {
			in.Extensions = []string{}
		}
	}
	cert, err := s.Core.SignSSH(s.actor(r), in)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/ssh", http.StatusSeeOther)
		return
	}
	s.render(w, r, "ssh_cert", "SSH certificate", "ssh", sshCertData(cert, s.sshSetupData(in.TenantID)))
}

func (s *Server) sshCertDownload(w http.ResponseWriter, r *http.Request) {
	c, err := s.Core.SSHCert(s.actor(r), r.PathValue("id"))
	if err != nil || c.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "not found")
		return
	}
	var name string
	if c.Kind == "host" {
		name = fmt.Sprintf("ssh_host_%s_key-cert.pub", sshKeyName(c.KeyType))
	} else {
		name = fmt.Sprintf("id_%s-cert.pub", sshKeyName(c.KeyType))
	}
	sendFile(w, "text/plain; charset=utf-8", name, []byte(c.Certificate+"\n"))
}

func sshKeyName(t string) string {
	switch {
	case strings.Contains(t, "ed25519"):
		return "ed25519"
	case strings.Contains(t, "ecdsa"):
		return "ecdsa"
	default:
		return "rsa"
	}
}

func (s *Server) sshRevoke(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.RevokeSSH(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "SSH certificate revoked. Servers pick it up from the revoked-keys list (see below).")
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

// repoSSH serves public SSH CA keys, a known_hosts line and revoked keys.
func repoSSH(c *core.Core, mux *http.ServeMux) {
	mux.HandleFunc("GET /ssh/{tenant}/{file}", func(w http.ResponseWriter, r *http.Request) {
		t, err := c.TenantBySlug(r.PathValue("tenant"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		keys := func(kind string) []string {
			var out []string
			for _, ca := range c.SSHCAs(t.ID) {
				if ca.Kind == kind && ca.Status == core.StatusActive {
					out = append(out, ca.PublicKey)
				}
			}
			return out
		}
		switch r.PathValue("file") {
		case "user-ca.pub":
			fmt.Fprintln(w, strings.Join(keys("user"), "\n"))
		case "host-ca.pub":
			fmt.Fprintln(w, strings.Join(keys("host"), "\n"))
		case "known_hosts":
			pattern := "*"
			if len(t.AllowedDomains) > 0 {
				var p []string
				for _, d := range t.AllowedDomains {
					p = append(p, "*."+d, d)
				}
				pattern = strings.Join(p, ",")
			}
			for _, k := range keys("host") {
				fmt.Fprintf(w, "@cert-authority %s %s\n", pattern, k)
			}
		case "revoked_keys":
			fmt.Fprint(w, c.SSHRevokedKeys(t.ID))
		default:
			http.NotFound(w, r)
		}
	})
}
