// Package config loads Iridium's configuration file.
//
// The file format is a small subset of TOML: [sections], key = value pairs,
// basic and literal strings, integers, booleans and single-line string arrays.
package config

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config is the runtime configuration.
type Config struct {
	DataDir   string
	BackupDir string

	PKIHost      string
	AdminListen  string
	ACMEListen   string
	RepoListen   string
	AdminBaseURL string
	ACMEBaseURL  string
	RepoBaseURL  string

	TLSCertFile string
	TLSKeyFile  string
	AppKeyFile  string
	LogLevel    string

	ACMEHTTP01Port    int
	ACMEDNSResolvers  []string
	ACMEAllowLoopback bool

	BackupKeep int
	BackupHour int

	SessionIdleMinutes int
	SessionMaxHours    int
	// AltNames are extra DNS names for Iridium's own TLS certificate, e.g. the
	// old host name after a rename.
	AltNames []string
	// AuditSyslog forwards audit entries and checkpoints, e.g. "udp://192.168.1.10:514".
	AuditSyslog string
	// UpdateCheck asks GitHub once a day whether a newer release exists.
	UpdateCheck bool
	UpdateRepo  string
}

// Defaults returns a configuration with all defaults applied.
func Defaults() *Config {
	return &Config{
		DataDir:            "/var/lib/iridium",
		BackupDir:          "/var/backups/iridium",
		PKIHost:            "pki.example.internal",
		AdminListen:        ":8443",
		ACMEListen:         ":9443",
		RepoListen:         ":80",
		LogLevel:           "info",
		ACMEHTTP01Port:     80,
		BackupKeep:         14,
		BackupHour:         3,
		SessionIdleMinutes: 30,
		SessionMaxHours:    12,
		UpdateCheck:        true,
		UpdateRepo:         "ArgonHC/iridium-ca",
	}
}

// Load reads path. A missing file is an error.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vals, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c := Defaults()
	if err := c.apply(vals); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Finalize()
	return c, c.Validate()
}

// Finalize derives URLs that were not set explicitly.
func (c *Config) Finalize() {
	if c.RepoBaseURL == "" {
		c.RepoBaseURL = baseURL("http", c.PKIHost, c.RepoListen, "80")
	}
	if c.ACMEBaseURL == "" {
		c.ACMEBaseURL = baseURL("https", c.PKIHost, c.ACMEListen, "443")
	}
	if c.AdminBaseURL == "" {
		c.AdminBaseURL = baseURL("https", c.PKIHost, c.AdminListen, "443")
	}
	c.RepoBaseURL = strings.TrimRight(c.RepoBaseURL, "/")
	c.ACMEBaseURL = strings.TrimRight(c.ACMEBaseURL, "/")
	c.AdminBaseURL = strings.TrimRight(c.AdminBaseURL, "/")
}

func baseURL(scheme, host, listen, defPort string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || port == defPort {
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// Validate checks the configuration for obvious mistakes.
func (c *Config) Validate() error {
	if c.DataDir == "" {
		return fmt.Errorf("server.data_dir must be set")
	}
	if c.PKIHost == "" || strings.ContainsAny(c.PKIHost, "/: ") {
		return fmt.Errorf("server.pki_host must be a plain hostname")
	}
	for name, l := range map[string]string{"admin_listen": c.AdminListen, "acme_listen": c.ACMEListen, "repo_listen": c.RepoListen} {
		if l == "" {
			continue // empty disables the listener
		}
		if _, _, err := net.SplitHostPort(l); err != nil {
			return fmt.Errorf("server.%s: %v", name, err)
		}
	}
	if c.ACMEHTTP01Port <= 0 || c.ACMEHTTP01Port > 65535 {
		return fmt.Errorf("acme.http01_port out of range")
	}
	if c.UpdateRepo != "" && strings.Count(c.UpdateRepo, "/") != 1 {
		return fmt.Errorf("updates.repo must look like owner/name")
	}
	if c.BackupHour < 0 || c.BackupHour > 23 {
		return fmt.Errorf("backup.hour must be 0-23")
	}
	return nil
}

func (c *Config) apply(vals map[string]any) error {
	str := map[string]*string{
		"server.data_dir": &c.DataDir, "server.pki_host": &c.PKIHost,
		"server.admin_listen": &c.AdminListen, "server.acme_listen": &c.ACMEListen, "server.repo_listen": &c.RepoListen,
		"server.admin_base_url": &c.AdminBaseURL, "server.acme_base_url": &c.ACMEBaseURL, "server.repo_base_url": &c.RepoBaseURL,
		"server.tls_cert_file": &c.TLSCertFile, "server.tls_key_file": &c.TLSKeyFile,
		"server.app_key_file": &c.AppKeyFile, "log.level": &c.LogLevel, "backup.dir": &c.BackupDir, "audit.syslog": &c.AuditSyslog, "updates.repo": &c.UpdateRepo,
	}
	ints := map[string]*int{
		"acme.http01_port": &c.ACMEHTTP01Port, "backup.keep": &c.BackupKeep, "backup.hour": &c.BackupHour,
		"session.idle_minutes": &c.SessionIdleMinutes, "session.max_hours": &c.SessionMaxHours,
	}
	bools := map[string]*bool{"acme.allow_loopback": &c.ACMEAllowLoopback, "updates.check": &c.UpdateCheck}
	lists := map[string]*[]string{"acme.dns_resolvers": &c.ACMEDNSResolvers, "server.alt_names": &c.AltNames}
	for k, v := range vals {
		switch {
		case str[k] != nil:
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("%s: expected string", k)
			}
			*str[k] = s
		case ints[k] != nil:
			n, ok := v.(int64)
			if !ok {
				return fmt.Errorf("%s: expected integer", k)
			}
			if n < math.MinInt32 || n > math.MaxInt32 {
				return fmt.Errorf("%s: %d is out of range", k, n)
			}
			*ints[k] = int(n)
		case bools[k] != nil:
			b, ok := v.(bool)
			if !ok {
				return fmt.Errorf("%s: expected boolean", k)
			}
			*bools[k] = b
		case lists[k] != nil:
			l, ok := v.([]string)
			if !ok {
				return fmt.Errorf("%s: expected array of strings", k)
			}
			*lists[k] = l
		default:
			return fmt.Errorf("unknown setting %q", k)
		}
	}
	return nil
}

func parse(f *os.File) (map[string]any, error) {
	out := map[string]any{}
	section := ""
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(stripComment(sc.Text()))
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "[") {
			if !strings.HasSuffix(s, "]") {
				return nil, fmt.Errorf("line %d: bad section header", line)
			}
			section = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", line)
		}
		key := strings.TrimSpace(k)
		if section != "" {
			key = section + "." + key
		}
		val, err := parseValue(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", line, err)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %s", line, key)
		}
		out[key] = val
	}
	return out, sc.Err()
}

// stripComment removes a trailing # comment that is not inside a string.
func stripComment(s string) string {
	inBasic, inLit, esc := false, false, false
	for i, r := range s {
		switch {
		case esc:
			esc = false
		case inBasic && r == '\\':
			esc = true
		case r == '"' && !inLit:
			inBasic = !inBasic
		case r == '\'' && !inBasic:
			inLit = !inLit
		case r == '#' && !inBasic && !inLit:
			return s[:i]
		}
	}
	return s
}

func parseValue(s string) (any, error) {
	switch {
	case s == "true":
		return true, nil
	case s == "false":
		return false, nil
	case strings.HasPrefix(s, "\""):
		v, err := strconv.Unquote(s)
		if err != nil {
			return nil, fmt.Errorf("bad string %s", s)
		}
		return v, nil
	case strings.HasPrefix(s, "'"):
		if len(s) < 2 || !strings.HasSuffix(s, "'") {
			return nil, fmt.Errorf("bad literal string %s", s)
		}
		return s[1 : len(s)-1], nil
	case strings.HasPrefix(s, "["):
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("arrays must be on one line")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		list := []string{}
		if inner == "" {
			return list, nil
		}
		for _, part := range splitArray(inner) {
			v, err := parseValue(strings.TrimSpace(part))
			if err != nil {
				return nil, err
			}
			str, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("only string arrays are supported")
			}
			list = append(list, str)
		}
		return list, nil
	default:
		n, err := strconv.ParseInt(strings.ReplaceAll(s, "_", ""), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unsupported value %s", s)
		}
		return n, nil
	}
}

func splitArray(s string) []string {
	var parts []string
	inStr, esc, start := false, false, 0
	for i, r := range s {
		switch {
		case esc:
			esc = false
		case r == '\\':
			esc = true
		case r == '"' || r == '\'':
			inStr = !inStr
		case r == ',' && !inStr:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if rest := strings.TrimSpace(s[start:]); rest != "" {
		parts = append(parts, rest)
	}
	return parts
}

// Ports returns the TCP ports of the configured listeners.
func (c *Config) Ports() []int {
	var out []int
	for _, l := range []string{c.AdminListen, c.ACMEListen, c.RepoListen} {
		if _, p, err := net.SplitHostPort(l); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}
