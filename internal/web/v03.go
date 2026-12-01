package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/hostcheck"
	"github.com/ArgonHC/iridium-ca/internal/update"
)

func (s *Server) v03Routes(mux *http.ServeMux) {
	a := s.authed
	mux.Handle("GET /host", a(s.hostPage))
	mux.Handle("POST /settings/update-check", a(s.updateCheckPost))
}

func (s *Server) updateStatus() update.Status {
	if s.Updates == nil {
		return update.Status{Current: buildinfo.Version}
	}
	return s.Updates.Status()
}

func (s *Server) hostReport() (hostcheck.Report, bool) {
	rep, err := hostcheck.Load(s.Cfg.DataDir)
	return rep, err == nil
}

// hostIssues counts failed and recommended checks for the navigation badge.
func (s *Server) hostIssues() int {
	rep, ok := s.hostReport()
	if !ok {
		return 0
	}
	m := rep.Counts()
	return m[hostcheck.Fail] + m[hostcheck.Warn]
}

func (s *Server) hostFails() int {
	rep, ok := s.hostReport()
	if !ok {
		return 0
	}
	return rep.Counts()[hostcheck.Fail]
}

func (s *Server) hostPage(w http.ResponseWriter, r *http.Request) {
	if s.actor(r).Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can see the host security report.")
		return
	}
	rep, ok := s.hostReport()
	data := map[string]any{"OK": ok, "R": rep}
	if ok {
		data["Counts"] = rep.Counts()
		data["Score"] = rep.Score()
		data["Stale"] = time.Since(rep.Generated) > 48*time.Hour
	}
	s.render(w, r, "host", "Host security", "host", data)
}

func (s *Server) updateCheckPost(w http.ResponseWriter, r *http.Request) {
	if s.actor(r).Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	switch {
	case s.Updates == nil || !s.Updates.Enabled:
		s.flash(r, "The update check is disabled ([updates] check = false in iridium.toml).")
	default:
		st := s.Updates.Check()
		switch {
		case st.Err != "":
			s.flashErr(r, errors.New("Update check failed: "+st.Err))
		case st.Available:
			s.flash(r, "Update available: "+st.Latest.Tag+".")
		default:
			s.flash(r, "Iridium is up to date ("+st.Current+").")
		}
	}
	http.Redirect(w, r, "/settings#updates", http.StatusSeeOther)
}
