package app

import (
	"encoding/json"
	"log/slog"
	"log/syslog"
	"net/url"
	"strings"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// syslogForwarder sends every audit entry and every checkpoint to a remote
// syslog server (audit.syslog = "udp://host:514" or "tcp://host:514"), so a
// copy of the audit trail exists outside this machine.
type syslogForwarder struct {
	addr, network string
	w             *syslog.Writer
	log           *slog.Logger
}

func newSyslogForwarder(raw string, log *slog.Logger) *syslogForwarder {
	f := &syslogForwarder{log: log}
	if raw == "" {
		return f
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "udp" && u.Scheme != "tcp") || u.Host == "" {
		log.Error("audit.syslog must look like udp://host:514 or tcp://host:514", "value", raw)
		return f
	}
	f.network, f.addr = u.Scheme, u.Host
	if !strings.Contains(f.addr, ":") {
		f.addr += ":514"
	}
	return f
}

func (f *syslogForwarder) writer() *syslog.Writer {
	if f.addr == "" {
		return nil
	}
	if f.w == nil {
		w, err := syslog.Dial(f.network, f.addr, syslog.LOG_INFO|syslog.LOG_AUTH, "iridium-audit")
		if err != nil {
			f.log.Warn("syslog connection failed", "addr", f.addr, "err", err)
			return nil
		}
		f.w = w
	}
	return f.w
}

func (f *syslogForwarder) send(line string) bool {
	w := f.writer()
	if w == nil {
		return false
	}
	if err := w.Info(line); err != nil {
		f.w.Close()
		f.w = nil
		return false
	}
	return true
}

type fwdPos struct{ Seq uint64 }

// forward sends audit entries written since the last call. The position is
// stored, so entries written while the server was unreachable follow later.
func (f *syslogForwarder) forward(c *core.Core) {
	if f.addr == "" {
		return
	}
	var pos fwdPos
	c.DB.View(func(tx *store.Tx) error { tx.Get("syslog_pos", "pos", &pos); return nil })
	if pos.Seq == 0 {
		pos.Seq = c.AuditHeadSeq()
		c.DB.Update(func(tx *store.Tx) error { return tx.Put("syslog_pos", "pos", pos) })
		return
	}
	for _, e := range c.AuditSince(pos.Seq, 500) {
		e.PrevMAC = nil
		b, _ := json.Marshal(e)
		if !f.send(string(b)) {
			break
		}
		pos.Seq = e.Seq
	}
	c.DB.Update(func(tx *store.Tx) error { return tx.Put("syslog_pos", "pos", pos) })
}
