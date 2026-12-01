// Package app wires Iridium's components into the long-running service.
package app

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/hostcheck"
	"github.com/ArgonHC/iridium-ca/internal/monitor"
	"github.com/ArgonHC/iridium-ca/internal/notify"
	"github.com/ArgonHC/iridium-ca/internal/store"
	"github.com/ArgonHC/iridium-ca/internal/update"
	"github.com/ArgonHC/iridium-ca/internal/web"
)

// ExitNotSetup is returned (EX_CONFIG) when serve runs before setup; the
// systemd unit uses RestartPreventExitStatus=78 so it does not loop.
const ExitNotSetup = 78

// ErrNotSetup signals that setup has not been run.
var ErrNotSetup = errors.New("iridium is not initialised: stop the service and run 'sudo iridium setup'")

// NewLogger returns a JSON logger for journald.
func NewLogger(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// ParseKey accepts 32 raw bytes, 64 hex characters or base64.
func ParseKey(b []byte) ([]byte, error) {
	s := strings.TrimSpace(string(b))
	if len(b) == 32 {
		return b, nil
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("expected a 32-byte key (64 hex characters)")
}

// LoadAppKey finds the app key: explicit path ("-" = stdin), the systemd
// credential iridium-app-key, or server.app_key_file.
func LoadAppKey(cfg *config.Config, explicit string) ([]byte, error) {
	var candidates []string
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "iridium-app-key"))
	}
	if cfg.AppKeyFile != "" {
		candidates = append(candidates, cfg.AppKeyFile)
	}
	for _, p := range candidates {
		var b []byte
		var err error
		switch {
		case p == "-":
			b, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
		case strings.HasSuffix(p, ".cred"):
			if _, serr := os.Stat(p); serr != nil {
				err = serr
				break
			}
			// Outside the service: decrypt the systemd credential (needs root).
			b, err = exec.Command("systemd-creds", "decrypt", "--name=iridium-app-key", p, "-").Output()
			if err != nil {
				err = fmt.Errorf("systemd-creds decrypt %s: %w (run as root)", p, err)
			}
		default:
			b, err = os.ReadFile(p)
		}
		if err != nil {
			if p == explicit {
				return nil, err
			}
			continue
		}
		k, err := ParseKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		return k, nil
	}
	return nil, errors.New("app key not found: expected the systemd credential 'iridium-app-key', server.app_key_file or --app-key-file")
}

// WriteAppKey stores the app key at explicit or server.app_key_file. A path
// ending in .cred is written with systemd-creds encrypt.
func WriteAppKey(cfg *config.Config, explicit string, key []byte) error {
	p := explicit
	if p == "" {
		p = cfg.AppKeyFile
	}
	if p == "" {
		return errors.New("no app key location: set server.app_key_file or pass --output")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data := hex.EncodeToString(key)
	if strings.HasSuffix(p, ".cred") {
		cmd := exec.Command("systemd-creds", "encrypt", "--name=iridium-app-key", "-", p)
		cmd.Stdin = strings.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("systemd-creds encrypt: %v: %s", err, out)
		}
		return nil
	}
	if err := os.WriteFile(p+".tmp", []byte(data+"\n"), 0o600); err != nil {
		return err
	}
	if st, err := os.Stat(cfg.DataDir); err == nil && os.Geteuid() == 0 {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(p+".tmp", int(sys.Uid), int(sys.Gid))
		}
	}
	return os.Rename(p+".tmp", p)
}

// Serve runs the service until ctx is cancelled.
func Serve(ctx context.Context, cfg *config.Config, cfgPath string, log *slog.Logger) error {
	appKey, err := LoadAppKey(cfg, "")
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	c, err := core.New(db, cfg, appKey, log)
	if err != nil {
		return err
	}
	if err := c.CheckSchema(); err != nil {
		return err
	}
	if !c.IsSetup() {
		return ErrNotSetup
	}
	tlsMgr, err := web.NewTLSManager(c, cfg, log)
	if err != nil {
		return err
	}
	acmeSvc := &acme.Service{Core: c, Base: cfg.ACMEBaseURL}
	notifier := notify.New(c, log)
	ws, err := web.New(c, cfg, log)
	if err != nil {
		return err
	}
	mon := monitor.New(c)
	upd := update.New(cfg.UpdateRepo, buildinfo.Version, cfg.UpdateCheck)
	notifier.Monitor, notifier.BackupDir = mon, cfg.BackupDir
	notifier.System = systemSource{upd: upd, dataDir: cfg.DataDir}
	ws.ACME, ws.Notify, ws.Monitor, ws.TLS, ws.Updates = acmeSvc, notifier, mon, tlsMgr, upd
	acmeSrv := acme.NewServer(acmeSvc, acme.NewValidator(cfg.ACMEHTTP01Port, cfg.ACMEDNSResolvers, cfg.ACMEAllowLoopback), log)

	c.OnUnseal = func() {
		c.Maintain()
		tlsMgr.Maintain()
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, "iridium-unseal")); err == nil {
			if k, err := ParseKey(b); err == nil {
				if err := c.UnsealWithCredential(k); err != nil {
					log.Error("auto-unseal failed", "err", err)
				} else {
					log.Info("auto-unsealed with the systemd credential")
				}
			}
		}
	}

	adminHandler := ws.Handler()
	acmeHandler := acmeSrv.Handler()
	type listener struct {
		name, addr string
		h          http.Handler
		tls        bool
	}
	var ls []listener
	if cfg.ACMEListen != "" && cfg.ACMEListen == cfg.AdminListen {
		combined := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/acme/") {
				acmeHandler.ServeHTTP(w, r)
				return
			}
			adminHandler.ServeHTTP(w, r)
		})
		ls = append(ls, listener{"admin+acme", cfg.AdminListen, combined, true})
	} else {
		if cfg.AdminListen != "" {
			ls = append(ls, listener{"admin", cfg.AdminListen, adminHandler, true})
		}
		if cfg.ACMEListen != "" {
			ls = append(ls, listener{"acme", cfg.ACMEListen, acmeHandler, true})
		}
	}
	if cfg.RepoListen != "" {
		ls = append(ls, listener{"repository", cfg.RepoListen, web.RepoHandler(c), false})
	}
	errCh := make(chan error, len(ls))
	var servers []*http.Server
	for _, l := range ls {
		srv := &http.Server{Handler: l.h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second,
			IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			return fmt.Errorf("%s listener on %s: %w", l.name, l.addr, err)
		}
		if l.tls {
			srv.TLSConfig = tlsMgr.TLSConfig()
		}
		servers = append(servers, srv)
		log.Info("listening", "listener", l.name, "addr", l.addr, "tls", l.tls)
		go func(l listener, srv *http.Server, ln net.Listener) {
			var err error
			if l.tls {
				err = srv.ServeTLS(ln, "", "")
			} else {
				err = srv.Serve(ln)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s: %w", l.name, err)
			}
		}(l, srv, ln)
	}
	sdNotify("READY=1\nSTATUS=" + state(c))
	log.Info("iridium started", "version", buildinfo.Version, "pki_host", cfg.PKIHost, "state", state(c))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		scheduler(ctx, cfg, cfgPath, c, tlsMgr, acmeSvc, notifier, ws, mon, upd, log)
	}()

	select {
	case <-ctx.Done():
	case err = <-errCh:
		log.Error("listener failed", "err", err)
	}
	sdNotify("STOPPING=1")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(shutdownCtx)
	}
	wg.Wait()
	return err
}

func state(c *core.Core) string {
	if c.Keys.Unsealed() {
		return "unsealed"
	}
	return "sealed - unseal in the web UI"
}

func scheduler(ctx context.Context, cfg *config.Config, cfgPath string, c *core.Core, tlsMgr *web.TLSManager, acmeSvc *acme.Service, n *notify.Service, ws *web.Server, mon *monitor.Service, upd *update.Checker, log *slog.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var lastMaintain, lastHourly, lastEndpoints time.Time
	// First update check two minutes after start, then daily.
	lastUpdate := time.Now().Add(-24*time.Hour + 2*time.Minute)
	fwd := newSyslogForwarder(cfg.AuditSyslog, log)
	checkpoint := func() {
		cp := c.MakeCheckpoint()
		fwd.send(cp.Text())
		go n.SendCheckpoint(cp)
	}
	lastBackupDay := ""
	cfgBytes, _ := os.ReadFile(cfgPath)
	run := func(now time.Time) {
		if now.Sub(lastMaintain) >= 10*time.Minute {
			lastMaintain = now
			c.Maintain()
			sdNotify("STATUS=" + state(c))
		}
		if now.Sub(lastEndpoints) >= 6*time.Hour {
			lastEndpoints = now
			go mon.CheckAll("*")
		}
		if cfg.UpdateCheck && now.Sub(lastUpdate) >= 24*time.Hour {
			lastUpdate = now
			go func() {
				before := upd.Status().Latest.Tag
				st := upd.Check()
				switch {
				case st.Err != "":
					log.Warn("update check failed", "err", st.Err)
				case st.Available && st.Latest.Tag != before:
					log.Info("update available", "installed", st.Current, "latest", st.Latest.Tag, "url", st.Latest.URL)
				}
			}()
		}
		if now.Sub(lastHourly) >= time.Hour {
			lastHourly = now
			tlsMgr.Maintain()
			acmeSvc.GC()
			ws.GC()
			n.Run()
		}
		// Signed audit checkpoint every 1000 entries (and daily, below).
		if head := c.AuditHeadSeq(); head >= c.LastCheckpoint().Seq+1000 {
			checkpoint()
		}
		fwd.forward(c)
		day := now.Format("2006-01-02")
		if now.Hour() == cfg.BackupHour && day != lastBackupDay && cfg.BackupDir != "" {
			lastBackupDay = day
			extra := map[string][]byte{}
			if len(cfgBytes) > 0 {
				extra["iridium.toml"] = cfgBytes
			}
			if p, err := c.BackupToDir(cfg.BackupDir, buildinfo.Version, "daily", cfg.BackupKeep, extra); err != nil {
				log.Error("daily backup failed", "err", err)
			} else {
				log.Info("daily backup written", "file", p)
				if c.Settings().RemoteURL != "" {
					go func() {
						if err := c.CopyBackupRemote(p); err != nil {
							log.Error("remote backup copy failed", "err", err)
						}
					}()
				}
			}
			checkpoint()
		}
	}
	run(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			run(now)
		}
	}
}

// sdNotify implements the systemd notification protocol without libsystemd.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}

// systemSource feeds the "system" notification event.
type systemSource struct {
	upd     *update.Checker
	dataDir string
}

func (s systemSource) SystemLines(now time.Time) (lines, keys []string) {
	lines, keys = s.upd.SystemLines()
	l, k := hostcheck.SystemLines(s.dataDir, now)
	return append(lines, l...), append(keys, k...)
}
