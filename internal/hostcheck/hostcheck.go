// Package hostcheck inspects the Linux host Iridium runs on and recommends
// hardening steps. It runs as root from iridium-host-check.service (the
// Iridium service itself is sandboxed and cannot see the host) and writes a
// JSON report that the web UI shows to super admins.
package hostcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Status values.
const (
	Pass = "pass" // good
	Warn = "warn" // recommended change
	Fail = "fail" // action required
	Info = "info" // note, no action needed
	Skip = "skip" // could not be checked
)

// Check is one finding.
type Check struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// OS describes the distribution.
type OS struct {
	ID        string `json:"id"`
	Like      string `json:"like"`
	Version   string `json:"version"`
	Name      string `json:"name"`
	Family    string `json:"family"` // debian, rhel, suse, other
	Supported bool   `json:"supported"`
	Kernel    string `json:"kernel"`
	Systemd   int    `json:"systemd"`
}

// Report is the result of a run.
type Report struct {
	Generated time.Time `json:"generated"`
	Version   string    `json:"version"`
	Host      string    `json:"host"`
	OS        OS        `json:"os"`
	Container string    `json:"container,omitempty"`
	Root      bool      `json:"root"`
	Checks    []Check   `json:"checks"`
}

// Counts returns the number of checks per status.
func (r Report) Counts() map[string]int {
	m := map[string]int{}
	for _, c := range r.Checks {
		m[c.Status]++
	}
	return m
}

// Score is 0-100: passes against recommendations and (double-weighted) failures.
func (r Report) Score() int {
	m := r.Counts()
	d := m[Pass] + m[Warn] + 2*m[Fail]
	if d == 0 {
		return 100
	}
	return 100 * m[Pass] / d
}

// Categories returns the categories in display order.
func (r Report) Categories() []string {
	order := []string{"System", "SSH", "Network", "Updates", "Accounts", "Iridium", "Storage", "Kernel"}
	seen := map[string]bool{}
	for _, c := range r.Checks {
		seen[c.Category] = true
	}
	var out []string
	for _, c := range order {
		if seen[c] {
			out = append(out, c)
		}
	}
	return out
}

// In returns the checks of one category, most severe first.
func (r Report) In(cat string) []Check {
	rank := map[string]int{Fail: 0, Warn: 1, Info: 2, Pass: 3, Skip: 4}
	var out []Check
	for _, c := range r.Checks {
		if c.Category == cat {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Status] < rank[out[j].Status] })
	return out
}

// Options configure a run.
type Options struct {
	Version    string
	ConfigPath string
	DataDir    string
	BackupDir  string
	Binary     string
	Ports      []int // Iridium's listener ports, for firewall advice
	// Root is a path prefix for all file reads (tests). Commands are skipped when set.
	Root string
	// Run overrides command execution (tests).
	Run func(name string, args ...string) (string, error)
}

type runner struct {
	o      Options
	rep    *Report
	inCT   bool
	isRoot bool
}

// Run performs all checks.
func Run(o Options) Report {
	host, _ := os.Hostname()
	rep := Report{Generated: time.Now().UTC().Truncate(time.Second), Version: o.Version, Host: host, Root: os.Geteuid() == 0}
	r := &runner{o: o, rep: &rep, isRoot: rep.Root || o.Root != ""}
	rep.OS = r.detectOS()
	rep.Container = r.container()
	r.inCT = rep.Container != ""
	r.system()
	r.ssh()
	r.firewall()
	r.listening()
	r.updates()
	r.timeSync()
	r.mac()
	r.accounts()
	r.iridium()
	r.storage()
	r.kernel()
	return rep
}

func (r *runner) add(c Check) { r.rep.Checks = append(r.rep.Checks, c) }

func (r *runner) path(p string) string { return filepath.Join(r.o.Root, p) }

func (r *runner) read(p string) (string, error) {
	b, err := os.ReadFile(r.path(p))
	return string(b), err
}

func (r *runner) exists(p string) bool {
	_, err := os.Stat(r.path(p))
	return err == nil
}

// cmd runs a command with a timeout; output is trimmed.
func (r *runner) cmd(name string, args ...string) (string, error) {
	if r.o.Run != nil {
		return r.o.Run(name, args...)
	}
	if r.o.Root != "" {
		return "", errors.New("commands disabled")
	}
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = &out, &out
	c.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=")
	err := c.Run()
	return strings.TrimSpace(out.String()), err
}

func (r *runner) has(name string) bool {
	if r.o.Run != nil {
		_, err := r.o.Run("which", name)
		return err == nil
	}
	_, err := exec.LookPath(name)
	return err == nil
}

// ---------------------------------------------------------------------------
// System

func parseOSRelease(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `'"`)
		}
		m[k] = v
	}
	return m
}

// Family maps an os-release ID/ID_LIKE to a package family.
func Family(id, like string) string {
	all := " " + id + " " + like + " "
	switch {
	case strings.Contains(all, " debian ") || strings.Contains(all, " ubuntu "):
		return "debian"
	case strings.Contains(all, " rhel ") || strings.Contains(all, " fedora ") || strings.Contains(all, " centos "):
		return "rhel"
	case strings.Contains(all, " suse ") || strings.Contains(all, "opensuse") || strings.Contains(all, " sles "):
		return "suse"
	}
	return "other"
}

// Supported lists tested distributions and their minimum major version.
var Supported = []struct {
	ID, Name, Min string
}{
	{"debian", "Debian", "12"},
	{"ubuntu", "Ubuntu LTS", "22.04"},
	{"rhel", "Red Hat Enterprise Linux", "9"},
	{"rocky", "Rocky Linux", "9"},
	{"almalinux", "AlmaLinux", "9"},
	{"centos", "CentOS Stream", "9"},
	{"opensuse-leap", "openSUSE Leap", "15.6"},
	{"sles", "SUSE Linux Enterprise Server", "15.6"},
}

// IsSupported reports whether id/version is in the supported list.
func IsSupported(id, version string) bool {
	for _, s := range Supported {
		if s.ID == id {
			return versionAtLeast(version, s.Min)
		}
	}
	return false
}

func versionAtLeast(v, min string) bool {
	a, b := strings.Split(v, "."), strings.Split(min, ".")
	for i := 0; i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x, _ = strconv.Atoi(a[i])
		}
		y, _ = strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return true
}

func (r *runner) detectOS() OS {
	s, _ := r.read("/etc/os-release")
	m := parseOSRelease(s)
	o := OS{ID: m["ID"], Like: m["ID_LIKE"], Version: m["VERSION_ID"], Name: m["PRETTY_NAME"]}
	o.Family = Family(o.ID, o.Like)
	o.Supported = IsSupported(o.ID, o.Version)
	if k, err := r.read("/proc/sys/kernel/osrelease"); err == nil {
		o.Kernel = strings.TrimSpace(k)
	}
	if out, err := r.cmd("systemctl", "--version"); err == nil {
		if f := strings.Fields(out); len(f) > 1 {
			o.Systemd, _ = strconv.Atoi(f[1])
		}
	}
	return o
}

func (r *runner) container() string {
	if s, err := r.read("/run/systemd/container"); err == nil && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if out, err := r.cmd("systemd-detect-virt", "--container"); err == nil && out != "none" && out != "" {
		return out
	}
	return ""
}

func (r *runner) system() {
	o := r.rep.OS
	c := Check{ID: "system.os", Category: "System", Title: "Operating system", Status: Pass, Detail: o.Name}
	if !o.Supported {
		c.Status = Warn
		c.Detail = fmt.Sprintf("%s is not on the list of tested distributions.", nz(o.Name, "Unknown distribution"))
		c.Fix = "Iridium is tested on Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL/Rocky/AlmaLinux/CentOS Stream 9/10 and openSUSE Leap/SLES 15.6+. Other systemd distributions usually work but are not tested."
	}
	r.add(c)
	if o.Systemd > 0 && o.Systemd < 247 {
		r.add(Check{ID: "system.systemd", Category: "System", Title: "systemd version", Status: Warn,
			Detail: fmt.Sprintf("systemd %d is older than 247: encrypted service credentials are not available, keys are stored as root-only files.", o.Systemd),
			Fix:    "Upgrade to a supported distribution release."})
	}
	if r.inCT {
		r.add(Check{ID: "system.container", Category: "System", Title: "Container", Status: Info,
			Detail: "Running in a " + r.rep.Container + " container. Kernel settings, time synchronisation, disk encryption and often the firewall are controlled by the host (e.g. Proxmox VE); those checks are shown as notes.",
			Fix:    "Harden the host as well: enable the Proxmox firewall for this container, keep the host updated and restrict access to its web UI and vzdump backups (they contain this container's data)."})
	}
	if !r.rep.Root {
		r.add(Check{ID: "system.root", Category: "System", Title: "Complete results", Status: Info,
			Detail: "The check ran without root privileges; several checks were skipped.", Fix: "Run: sudo iridium host-check"})
	}
	// Reboot required after updates.
	switch o.Family {
	case "debian":
		if r.exists("/run/reboot-required") {
			pk, _ := r.read("/run/reboot-required.pkgs")
			r.add(Check{ID: "system.reboot", Category: "System", Title: "Reboot required", Status: Warn,
				Detail: "Installed updates need a reboot: " + strings.Join(uniq(strings.Fields(pk)), ", "), Fix: "Plan a reboot: sudo systemctl reboot"})
		}
	case "rhel":
		if r.has("needs-restarting") {
			if _, err := r.cmd("needs-restarting", "-r"); err != nil && exitCode(err) == 1 {
				r.add(Check{ID: "system.reboot", Category: "System", Title: "Reboot required", Status: Warn,
					Detail: "Core libraries or the kernel were updated since the last boot.", Fix: "Plan a reboot: sudo systemctl reboot"})
			}
		}
	case "suse":
		if r.has("zypper") {
			if _, err := r.cmd("zypper", "needs-rebooting"); err != nil && exitCode(err) == 102 {
				r.add(Check{ID: "system.reboot", Category: "System", Title: "Reboot required", Status: Warn,
					Detail: "Core libraries or the kernel were updated since the last boot.", Fix: "Plan a reboot: sudo systemctl reboot"})
			}
		}
	}
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// ---------------------------------------------------------------------------
// SSH

// sshdConfig returns the effective sshd settings (lower-case keys).
func (r *runner) sshdConfig() (map[string]string, string) {
	if r.isRoot {
		if out, err := r.cmd("sshd", "-T"); err == nil && strings.Contains(out, "passwordauthentication") {
			return parseSSHDT(out), "sshd -T"
		}
	}
	m := map[string]string{}
	r.parseSSHDFile("/etc/ssh/sshd_config", m, 0)
	// OpenSSH defaults for the settings we look at.
	for k, v := range map[string]string{"passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "permitrootlogin": "prohibit-password",
		"pubkeyauthentication": "yes", "usepam": "no", "x11forwarding": "no", "maxauthtries": "6", "permitemptypasswords": "no"} {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	return m, "sshd_config"
}

func parseSSHDT(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			if _, dup := m[k]; !dup {
				m[strings.ToLower(k)] = strings.TrimSpace(v)
			}
		}
	}
	return m
}

// parseSSHDFile follows sshd's rules: the first value wins, Include is
// expanded in place, everything after the first Match block is ignored.
func (r *runner) parseSSHDFile(p string, m map[string]string, depth int) bool {
	if depth > 4 {
		return true
	}
	s, err := r.read(p)
	if err != nil {
		return true
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) < 2 {
			continue
		}
		k := strings.ToLower(f[0])
		switch k {
		case "match":
			return false
		case "include":
			for _, pat := range f[1:] {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				files, _ := filepath.Glob(r.path(pat))
				sort.Strings(files)
				for _, fp := range files {
					if !r.parseSSHDFile(strings.TrimPrefix(fp, r.o.Root), m, depth+1) {
						return false
					}
				}
			}
			continue
		case "challengeresponseauthentication":
			k = "kbdinteractiveauthentication"
		}
		if _, ok := m[k]; !ok {
			m[k] = strings.ToLower(f[1])
			if k == "trustedusercakeys" || k == "authorizedkeysfile" {
				m[k] = strings.Join(f[1:], " ")
			}
		}
	}
	return true
}

type keyInfo struct {
	user, typ string
	weak      bool
}

// authorizedKeys scans root's and regular users' authorized_keys files.
func (r *runner) authorizedKeys() ([]keyInfo, bool) {
	var homes []struct{ user, home string }
	passwd, err := r.read("/etc/passwd")
	if err != nil {
		return nil, false
	}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		if f[0] == "root" || (uid >= 1000 && uid < 60000 && !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false")) {
			homes = append(homes, struct{ user, home string }{f[0], f[5]})
		}
	}
	var keys []keyInfo
	readable := true
	for _, h := range homes {
		for _, name := range []string{".ssh/authorized_keys", ".ssh/authorized_keys2"} {
			s, err := r.read(filepath.Join(h.home, name))
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					readable = false
				}
				continue
			}
			for _, line := range strings.Split(s, "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				typ, bits := keyType(line)
				if typ == "" {
					continue
				}
				keys = append(keys, keyInfo{user: h.user, typ: typ, weak: typ == "ssh-dss" || (typ == "ssh-rsa" && bits > 0 && bits < 2048)})
			}
		}
	}
	return keys, readable
}

// keyType finds the key type in an authorized_keys line (options may precede it).
func keyType(line string) (string, int) {
	f := strings.Fields(line)
	for i, w := range f {
		if strings.HasPrefix(w, "ssh-") || strings.HasPrefix(w, "ecdsa-") || strings.HasPrefix(w, "sk-") {
			bits := 0
			if w == "ssh-rsa" && i+1 < len(f) {
				bits = rsaBits(f[i+1])
			}
			return w, bits
		}
	}
	return "", 0
}

func rsaBits(b64 string) int {
	raw, err := decodeB64(b64)
	if err != nil {
		return 0
	}
	// string "ssh-rsa", mpint e, mpint n
	var parts [][]byte
	for len(raw) >= 4 && len(parts) < 3 {
		n := int(raw[0])<<24 | int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
		if n < 0 || 4+n > len(raw) {
			return 0
		}
		parts = append(parts, raw[4:4+n])
		raw = raw[4+n:]
	}
	if len(parts) != 3 {
		return 0
	}
	n := bytes.TrimLeft(parts[2], "\x00")
	if len(n) == 0 {
		return 0
	}
	bits := (len(n)-1)*8 + bitLen(n[0])
	return bits
}

func bitLen(b byte) int {
	n := 0
	for b != 0 {
		n++
		b >>= 1
	}
	return n
}

func (r *runner) ssh() {
	if !r.exists("/usr/sbin/sshd") && !r.exists("/usr/bin/sshd") && !r.exists("/etc/ssh/sshd_config") {
		r.add(Check{ID: "ssh.server", Category: "SSH", Title: "SSH server", Status: Pass, Detail: "No SSH server is installed; access is through the console only."})
		return
	}
	cfg, source := r.sshdConfig()
	keys, readable := r.authorizedKeys()
	pwd := cfg["passwordauthentication"] == "yes" || (cfg["kbdinteractiveauthentication"] == "yes" && cfg["usepam"] == "yes")
	users := map[string]bool{}
	var weak []string
	for _, k := range keys {
		users[k.user] = true
		if k.weak {
			weak = append(weak, k.user+" ("+k.typ+")")
		}
	}
	ca := cfg["trustedusercakeys"]
	if ca == "none" {
		ca = ""
	}
	// Keys
	kc := Check{ID: "ssh.keys", Category: "SSH", Title: "SSH keys for logins"}
	switch {
	case len(keys) > 0:
		kc.Status, kc.Detail = Pass, fmt.Sprintf("%d authorized key(s) for: %s.", len(keys), strings.Join(sortedKeys(users), ", "))
	case ca != "":
		kc.Status, kc.Detail = Pass, "Logins use SSH certificates (TrustedUserCAKeys "+ca+")."
	case !readable && !r.isRoot:
		kc.Status, kc.Detail = Skip, "authorized_keys files are not readable without root."
	default:
		kc.Status, kc.Detail = Warn, "No SSH keys are set up. Logins rely on passwords."
		kc.Fix = "Create a key on your workstation (ssh-keygen -t ed25519) and copy it to this host (ssh-copy-id user@host). docs/HARDENING.md walks through it for Linux and Windows."
	}
	r.add(kc)
	if len(weak) > 0 {
		r.add(Check{ID: "ssh.weak_keys", Category: "SSH", Title: "Weak SSH keys", Status: Warn, Detail: "DSA or short RSA keys: " + strings.Join(weak, ", "),
			Fix: "Replace them with Ed25519 keys (ssh-keygen -t ed25519) and remove the old lines from authorized_keys."})
	}
	// Passwords
	pc := Check{ID: "ssh.password", Category: "SSH", Title: "Password logins over SSH"}
	if pwd {
		pc.Status, pc.Detail = Warn, "Passwords are accepted ("+source+"), so the host can be attacked by password guessing."
		pc.Fix = "After a key login works in a second session, create /etc/ssh/sshd_config.d/10-hardening.conf with\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\nthen check and reload: sudo sshd -t && sudo systemctl reload ssh (sshd on RHEL/SUSE)."
		if len(keys) == 0 && ca == "" {
			pc.Fix = "First set up SSH keys (see above) - disabling passwords without a working key locks you out. Then create /etc/ssh/sshd_config.d/10-hardening.conf with\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no"
		}
	} else {
		pc.Status, pc.Detail = Pass, "Only keys or certificates are accepted."
	}
	r.add(pc)
	// Root
	rc := Check{ID: "ssh.root", Category: "SSH", Title: "Root login over SSH"}
	switch cfg["permitrootlogin"] {
	case "yes":
		rc.Status = Fail
		if pwd {
			rc.Detail = "root may log in with a password."
		} else {
			rc.Status, rc.Detail = Warn, "root may log in (PermitRootLogin yes)."
		}
		rc.Fix = "Log in as a personal user and use sudo. Set PermitRootLogin no (or prohibit-password if automation needs root with a key)."
	case "no":
		rc.Status, rc.Detail = Pass, "Disabled."
	default:
		rc.Status, rc.Detail = Pass, "Only with a key ("+cfg["permitrootlogin"]+")."
	}
	r.add(rc)
	if cfg["permitemptypasswords"] == "yes" {
		r.add(Check{ID: "ssh.empty", Category: "SSH", Title: "Empty passwords", Status: Fail, Detail: "PermitEmptyPasswords yes", Fix: "Remove PermitEmptyPasswords or set it to no."})
	}
	// Brute-force protection
	if pwd {
		bc := Check{ID: "ssh.bruteforce", Category: "SSH", Title: "Brute-force protection"}
		active := ""
		for _, svc := range []string{"fail2ban", "sshguard", "crowdsec"} {
			if out, _ := r.cmd("systemctl", "is-active", svc); out == "active" {
				active = svc
			}
		}
		if active != "" {
			bc.Status, bc.Detail = Pass, active+" is active."
		} else {
			bc.Status, bc.Detail = Info, "No fail2ban, sshguard or CrowdSec found. Not needed once password logins are disabled."
			bc.Fix = "Prefer disabling password logins. Otherwise install fail2ban (Debian/Ubuntu: apt install fail2ban; RHEL family: EPEL)."
		}
		r.add(bc)
	}
	// Further settings
	var notes []string
	if cfg["x11forwarding"] == "yes" {
		notes = append(notes, "X11Forwarding yes")
	}
	if n, _ := strconv.Atoi(cfg["maxauthtries"]); n > 4 {
		notes = append(notes, "MaxAuthTries "+cfg["maxauthtries"])
	}
	if len(notes) > 0 {
		r.add(Check{ID: "ssh.settings", Category: "SSH", Title: "Session settings", Status: Info, Detail: strings.Join(notes, ", "),
			Fix: "Optional: X11Forwarding no and MaxAuthTries 3 in /etc/ssh/sshd_config.d/10-hardening.conf."})
	}
	cac := Check{ID: "ssh.ca", Category: "SSH", Title: "SSH certificates"}
	if ca != "" {
		cac.Status, cac.Detail = Pass, "sshd trusts a user CA ("+ca+")."
	} else {
		cac.Status, cac.Detail = Info, "Not used. Iridium can act as SSH CA: one trusted CA instead of authorized_keys on every server, no host-key warnings on clients."
		cac.Fix = "Web UI › SSH certificates."
	}
	r.add(cac)
}

// ---------------------------------------------------------------------------
// Network

func (r *runner) firewall() {
	c := Check{ID: "net.firewall", Category: "Network", Title: "Firewall"}
	ports := []string{"22/tcp"}
	for _, p := range r.o.Ports {
		ports = append(ports, strconv.Itoa(p)+"/tcp")
	}
	ports = uniq(ports)
	if out, err := r.cmd("ufw", "status"); err == nil && strings.Contains(out, "Status: active") {
		c.Status, c.Detail = Pass, "ufw is active."
	} else if out, err := r.cmd("firewall-cmd", "--state"); err == nil && strings.TrimSpace(out) == "running" {
		c.Status, c.Detail = Pass, "firewalld is running."
	} else if out, err := r.cmd("nft", "list", "ruleset"); err == nil && nftFilters(out) {
		c.Status, c.Detail = Pass, "nftables rules filter incoming traffic."
	} else if out, err := r.cmd("iptables", "-S", "INPUT"); err == nil && (strings.Contains(out, "-P INPUT DROP") || strings.Contains(out, "-j DROP") || strings.Contains(out, "-j REJECT")) {
		c.Status, c.Detail = Pass, "iptables rules filter incoming traffic."
	} else if !r.isRoot {
		c.Status, c.Detail = Skip, "Firewall rules are only visible to root."
	} else {
		c.Status, c.Detail = Warn, "No active host firewall found."
		if r.inCT {
			c.Status = Info
			c.Detail = "No firewall inside the container. That is fine if the host filters traffic for it."
		}
		switch r.rep.OS.Family {
		case "debian":
			c.Fix = "sudo apt install ufw\n"
			for _, p := range ports {
				c.Fix += "sudo ufw allow " + p + "\n"
			}
			c.Fix += "sudo ufw enable"
		case "rhel", "suse":
			c.Fix = "sudo systemctl enable --now firewalld\n"
			for _, p := range ports {
				c.Fix += "sudo firewall-cmd --permanent --add-port=" + p + "\n"
			}
			c.Fix += "sudo firewall-cmd --reload"
		default:
			c.Fix = "Allow only " + strings.Join(ports, ", ") + " from your networks."
		}
		if r.inCT {
			c.Fix = "Proxmox VE: Datacenter › Firewall on, then CT › Firewall › add rules for " + strings.Join(ports, ", ") + " and enable the firewall on the container's network device.\n\nOr inside the container:\n" + c.Fix
		}
	}
	r.add(c)
}

// nftFilters reports whether an nftables ruleset filters input traffic.
func nftFilters(ruleset string) bool {
	if !strings.Contains(ruleset, "hook input") {
		return false
	}
	return strings.Contains(ruleset, "policy drop") || strings.Contains(ruleset, " drop") || strings.Contains(ruleset, " reject")
}

type sock struct {
	addr string
	port int
	proc string
}

func (r *runner) listening() {
	var socks []sock
	if out, err := r.cmd("ss", "-H", "-tlnp"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			host, port, err := net.SplitHostPort(f[3])
			if err != nil {
				continue
			}
			p, _ := strconv.Atoi(port)
			proc := ""
			if i := strings.Index(line, `(("`); i >= 0 {
				proc = line[i+3:]
				proc = proc[:strings.IndexAny(proc+`"`, `"`)]
			}
			socks = append(socks, sock{strings.Trim(host, "[]"), p, proc})
		}
	} else {
		for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			s, _ := r.read(f)
			socks = append(socks, parseProcNet(s)...)
		}
	}
	if len(socks) == 0 {
		r.add(Check{ID: "net.listen", Category: "Network", Title: "Network services", Status: Skip, Detail: "Could not list listening sockets."})
		return
	}
	var exposed []string
	seen := map[string]bool{}
	for _, s := range socks {
		ip := net.ParseIP(strings.Split(s.addr, "%")[0])
		if ip != nil && ip.IsLoopback() || s.addr == "localhost" {
			continue
		}
		label := strconv.Itoa(s.port)
		if s.proc != "" {
			label += " (" + s.proc + ")"
		}
		if !seen[label] {
			seen[label] = true
			exposed = append(exposed, label)
		}
	}
	sort.Strings(exposed)
	c := Check{ID: "net.listen", Category: "Network", Title: "Network services", Status: Info,
		Detail: "Reachable from the network on TCP: " + strings.Join(exposed, ", ") + "."}
	if len(exposed) == 0 {
		c.Detail = "No TCP service listens on a non-loopback address."
	}
	c.Fix = "Every service listed here should be needed. A dedicated CA host should only run SSH and Iridium."
	r.add(c)
}

func parseProcNet(s string) []sock {
	var out []sock
	for _, line := range strings.Split(s, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" { // LISTEN
			continue
		}
		hexAddr, hexPort, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, _ := strconv.ParseUint(hexPort, 16, 16)
		addr := "0.0.0.0"
		if b, err := decodeHex(hexAddr); err == nil {
			switch len(b) {
			case 4:
				addr = net.IP{b[3], b[2], b[1], b[0]}.String()
			case 16:
				ip := make(net.IP, 16)
				for i := 0; i < 16; i += 4 {
					ip[i], ip[i+1], ip[i+2], ip[i+3] = b[i+3], b[i+2], b[i+1], b[i]
				}
				addr = ip.String()
			}
		}
		out = append(out, sock{addr: addr, port: int(p)})
	}
	return out
}

// ---------------------------------------------------------------------------
// Updates and time

func (r *runner) updates() {
	c := Check{ID: "updates.auto", Category: "Updates", Title: "Automatic security updates"}
	enabled := func(units ...string) string {
		for _, u := range units {
			if out, _ := r.cmd("systemctl", "is-enabled", u); out == "enabled" {
				return u
			}
		}
		return ""
	}
	switch r.rep.OS.Family {
	case "debian":
		conf := ""
		files, _ := filepath.Glob(r.path("/etc/apt/apt.conf.d/*"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			conf += string(b) + "\n"
		}
		on := regexpUnattended(conf)
		installed := r.exists("/usr/bin/unattended-upgrade")
		switch {
		case installed && on:
			c.Status, c.Detail = Pass, "unattended-upgrades installs security updates daily."
		case installed:
			c.Status, c.Detail = Warn, "unattended-upgrades is installed but not enabled."
			c.Fix = "sudo dpkg-reconfigure -plow unattended-upgrades"
		default:
			c.Status, c.Detail = Warn, "Security updates are not installed automatically."
			c.Fix = "sudo apt install unattended-upgrades\nsudo dpkg-reconfigure -plow unattended-upgrades"
		}
	case "rhel":
		if u := enabled("dnf-automatic-install.timer", "dnf5-automatic.timer", "dnf-automatic.timer"); u != "" {
			conf, _ := r.read("/etc/dnf/automatic.conf")
			if u == "dnf-automatic.timer" && !strings.Contains(strings.ReplaceAll(conf, " ", ""), "apply_updates=yes") {
				c.Status, c.Detail = Warn, "dnf-automatic only downloads updates (apply_updates = no)."
				c.Fix = "Set apply_updates = yes and upgrade_type = security in /etc/dnf/automatic.conf, or: sudo systemctl enable --now dnf-automatic-install.timer"
			} else {
				c.Status, c.Detail = Pass, u+" is enabled."
			}
		} else {
			c.Status, c.Detail = Warn, "Updates are not installed automatically."
			c.Fix = "sudo dnf install dnf-automatic\nsudo sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf\nsudo systemctl enable --now dnf-automatic-install.timer"
		}
	case "suse":
		if u := enabled("transactional-update.timer", "os-update.timer"); u != "" {
			c.Status, c.Detail = Pass, u+" is enabled."
		} else if files, _ := filepath.Glob(r.path("/etc/cron.*/*online_update*")); len(files) > 0 {
			c.Status, c.Detail = Pass, "Online update cron job is configured."
		} else {
			c.Status, c.Detail = Warn, "Patches are not installed automatically."
			c.Fix = "YaST › Software › Online Update Configuration › Automatic Online Update (category Security), or on SLES: SUSE Manager / RMT. The yast2-online-update-configuration package provides it."
		}
	default:
		c.Status, c.Detail = Skip, "Unknown package manager."
	}
	if r.o.Run == nil && r.o.Root == "" && !r.has("systemctl") {
		c.Status, c.Detail = Skip, "systemctl not available."
	}
	r.add(c)
}

func regexpUnattended(conf string) bool {
	for _, line := range strings.Split(conf, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "//") {
			continue
		}
		if strings.Contains(l, "APT::Periodic::Unattended-Upgrade") {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, "APT::Periodic::Unattended-Upgrade")), `";`)
			v = strings.Trim(strings.TrimSpace(v), `"`)
			return v != "0" && v != ""
		}
	}
	return false
}

func (r *runner) timeSync() {
	c := Check{ID: "system.time", Category: "System", Title: "Time synchronisation"}
	out, err := r.cmd("timedatectl", "show", "-p", "NTPSynchronized", "--value")
	switch {
	case err == nil && out == "yes":
		c.Status, c.Detail = Pass, "The clock is synchronised."
	case r.inCT:
		c.Status, c.Detail = Info, "The container uses the host's clock; make sure the host runs NTP (Proxmox: chrony)."
	case err != nil:
		if o2, err2 := r.cmd("chronyc", "tracking"); err2 == nil && strings.Contains(o2, "Normal") {
			c.Status, c.Detail = Pass, "chrony is tracking a time source."
		} else {
			c.Status, c.Detail = Skip, "timedatectl is not available."
		}
	default:
		c.Status, c.Detail = Warn, "The clock is not synchronised. Wrong time makes new certificates appear not yet valid or expired."
		c.Fix = "Debian/Ubuntu: sudo apt install systemd-timesyncd (or chrony)\nRHEL family/SUSE: sudo systemctl enable --now chronyd"
	}
	r.add(c)
}

func (r *runner) mac() {
	c := Check{ID: "system.mac", Category: "System", Title: "Mandatory access control"}
	if s, err := r.read("/sys/fs/selinux/enforce"); err == nil {
		if strings.TrimSpace(s) == "1" {
			c.Status, c.Detail = Pass, "SELinux is enforcing."
		} else {
			c.Status, c.Detail = Warn, "SELinux is permissive."
			c.Fix = "sudo setenforce 1 and set SELINUX=enforcing in /etc/selinux/config. The installer labels the Iridium binary (bin_t) so it runs under enforcing mode."
		}
	} else if s, err := r.read("/sys/module/apparmor/parameters/enabled"); err == nil && strings.TrimSpace(s) == "Y" {
		c.Status, c.Detail = Pass, "AppArmor is enabled."
	} else if r.inCT {
		c.Status, c.Detail = Info, "Controlled by the container host."
	} else {
		c.Status, c.Detail = Info, "Neither SELinux nor AppArmor is active. Iridium's systemd sandbox still applies."
	}
	r.add(c)
}

// ---------------------------------------------------------------------------
// Accounts

func (r *runner) accounts() {
	passwd, err := r.read("/etc/passwd")
	if err != nil {
		return
	}
	var uid0, logins []string
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if f[2] == "0" && f[0] != "root" {
			uid0 = append(uid0, f[0])
		}
		if !strings.HasSuffix(f[6], "nologin") && !strings.HasSuffix(f[6], "false") && !strings.HasSuffix(f[6], "sync") && f[6] != "" {
			logins = append(logins, f[0])
		}
	}
	if len(uid0) > 0 {
		r.add(Check{ID: "accounts.uid0", Category: "Accounts", Title: "Additional root accounts", Status: Fail,
			Detail: "UID 0 besides root: " + strings.Join(uid0, ", "), Fix: "Remove these accounts or give them a regular UID and sudo rights."})
	}
	if shadow, err := r.read("/etc/shadow"); err == nil {
		var empty []string
		for _, line := range strings.Split(shadow, "\n") {
			f := strings.Split(line, ":")
			if len(f) > 1 && f[1] == "" {
				empty = append(empty, f[0])
			}
		}
		c := Check{ID: "accounts.empty", Category: "Accounts", Title: "Accounts without password", Status: Pass, Detail: "None."}
		if len(empty) > 0 {
			c.Status, c.Detail, c.Fix = Fail, "Empty password: "+strings.Join(empty, ", "), "Set a password (sudo passwd NAME) or lock the account (sudo passwd -l NAME)."
		}
		r.add(c)
	}
	r.add(Check{ID: "accounts.logins", Category: "Accounts", Title: "Accounts with a login shell", Status: Info, Detail: strings.Join(logins, ", "),
		Fix: "Remove accounts nobody uses. Everyone with sudo or root access can read the CA's backups and, with auto-unseal, unseal it."})
	var nopass []string
	files := []string{"/etc/sudoers"}
	more, _ := filepath.Glob(r.path("/etc/sudoers.d/*"))
	for _, f := range more {
		files = append(files, strings.TrimPrefix(f, r.o.Root))
	}
	for _, f := range files {
		s, _ := r.read(f)
		for _, line := range strings.Split(s, "\n") {
			l := strings.TrimSpace(line)
			if !strings.HasPrefix(l, "#") && strings.Contains(l, "NOPASSWD") {
				nopass = append(nopass, filepath.Base(f)+": "+l)
			}
		}
	}
	if len(nopass) > 0 {
		r.add(Check{ID: "accounts.sudo", Category: "Accounts", Title: "sudo without password", Status: Info, Detail: strings.Join(nopass, "; "),
			Fix: "Acceptable for automation accounts that log in with keys only; otherwise require the password."})
	}
}

// ---------------------------------------------------------------------------
// Iridium

func (r *runner) iridium() {
	perm := func(id, title, p string, wantDir bool, maxMode os.FileMode, rootOwned bool) {
		fi, err := os.Stat(r.path(p))
		if err != nil {
			return
		}
		c := Check{ID: id, Category: "Iridium", Title: title, Status: Pass, Detail: fmt.Sprintf("%s %s", fi.Mode().Perm(), p)}
		var problems []string
		if fi.Mode().Perm()&^maxMode != 0 {
			problems = append(problems, fmt.Sprintf("mode %s is wider than %s", fi.Mode().Perm(), maxMode))
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && rootOwned && st.Uid != 0 && r.o.Root == "" {
			problems = append(problems, "not owned by root")
		}
		if len(problems) > 0 {
			c.Status, c.Detail = Fail, p+": "+strings.Join(problems, ", ")
			if wantDir {
				c.Fix = fmt.Sprintf("sudo chmod %o %s", maxMode, p)
			} else {
				c.Fix = fmt.Sprintf("sudo chown root:%s %s && sudo chmod %o %s", groupFor(p), p, maxMode, p)
			}
		}
		r.add(c)
	}
	if r.o.ConfigPath != "" {
		perm("iridium.config", "Configuration file", r.o.ConfigPath, false, 0o640, true)
	}
	if r.o.DataDir != "" {
		perm("iridium.data", "Data directory", r.o.DataDir, true, 0o750, false)
	}
	if r.o.Binary != "" {
		perm("iridium.binary", "Program file", r.o.Binary, false, 0o755, true)
	}
	if r.exists("/etc/iridium/credentials/iridium-unseal.cred") || r.exists("/etc/iridium/credentials/iridium-unseal") {
		r.add(Check{ID: "iridium.autounseal", Category: "Iridium", Title: "Auto-unseal", Status: Info,
			Detail: "The CA keys are unlocked automatically at boot. Root on this host (and anyone with a full disk or VM backup) can use them.",
			Fix:    "Keep it if unattended restarts matter more. Otherwise remove the credential and unseal in the web UI after each restart."})
	}
	if out, err := r.cmd("systemd-analyze", "security", "--no-pager", "iridium.service"); err == nil {
		score := exposure(out)
		c := Check{ID: "iridium.sandbox", Category: "Iridium", Title: "Service sandbox", Status: Pass, Detail: fmt.Sprintf("systemd exposure level %.1f (0 = fully sandboxed, 10 = unrestricted).", score)}
		if score > 4 {
			c.Status, c.Fix = Warn, "The shipped iridium.service is sandboxed (around 1-2). Compare /etc/systemd/system/iridium.service and drop-ins with the version in the release."
		}
		if score >= 0 {
			r.add(c)
		}
	}
	if r.o.BackupDir != "" {
		var newest time.Time
		files, _ := filepath.Glob(r.path(filepath.Join(r.o.BackupDir, "iridium-*.tar.gz")))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
		c := Check{ID: "iridium.backup", Category: "Iridium", Title: "Backups"}
		switch {
		case newest.IsZero():
			c.Status, c.Detail = Warn, "No backup in "+r.o.BackupDir+"."
			c.Fix = "Backups are written daily by the service. Check System settings › Backups and copy them off the host (remote target or your own backup job)."
		case time.Since(newest) > 36*time.Hour:
			c.Status, c.Detail = Warn, "The newest backup is from "+newest.Format("2006-01-02 15:04")+"."
			c.Fix = "Check the service log: journalctl -u iridium | grep -i backup"
		default:
			c.Status, c.Detail = Pass, "Newest backup: "+newest.Format("2006-01-02 15:04")+". Keep a copy off this host."
		}
		r.add(c)
	}
}

func groupFor(p string) string {
	if strings.Contains(p, "iridium.toml") {
		return "iridium"
	}
	return "root"
}

func exposure(out string) float64 {
	i := strings.LastIndex(out, "Overall exposure level")
	if i < 0 {
		return -1
	}
	rest := out[i:]
	if j := strings.Index(rest, ":"); j >= 0 {
		f := strings.Fields(rest[j+1:])
		if len(f) > 0 {
			v, err := strconv.ParseFloat(f[0], 64)
			if err == nil {
				return v
			}
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// Storage and kernel

func (r *runner) storage() {
	dir := nz(r.o.DataDir, "/var/lib/iridium")
	var st syscall.Statfs_t
	if err := syscall.Statfs(r.path(dir), &st); err == nil && st.Blocks > 0 {
		free := float64(st.Bavail) / float64(st.Blocks) * 100
		c := Check{ID: "storage.space", Category: "Storage", Title: "Free disk space", Status: Pass, Detail: fmt.Sprintf("%.0f%% free on the file system of %s.", free, dir)}
		if free < 10 {
			c.Status, c.Fix = Warn, "Free up space or grow the disk; the CA stops writing when the disk is full."
		}
		r.add(c)
	}
	if !r.inCT {
		if src, err := r.cmd("findmnt", "-no", "SOURCE", "-T", dir); err == nil && src != "" {
			out, _ := r.cmd("lsblk", "-sno", "TYPE", src)
			c := Check{ID: "storage.encryption", Category: "Storage", Title: "Disk encryption", Status: Info,
				Detail: "The data directory is not on an encrypted block device. Iridium encrypts CA keys itself; certificates, audit log and configuration are stored in plain text.",
				Fix:    "Optional: use LUKS, or encrypt the hypervisor storage. Backups are always encrypted."}
			if strings.Contains(out, "crypt") {
				c.Status, c.Detail, c.Fix = Pass, "The data directory is on an encrypted device.", ""
			}
			r.add(c)
		}
	}
	if s, err := r.read("/proc/swaps"); err == nil {
		var plain []string
		for _, line := range strings.Split(s, "\n")[1:] {
			f := strings.Fields(line)
			if len(f) > 0 && !strings.Contains(f[0], "zram") && !strings.Contains(f[0], "/dev/dm-") && !strings.Contains(f[0], "/dev/mapper/") {
				plain = append(plain, f[0])
			}
		}
		if len(plain) > 0 && !r.inCT {
			r.add(Check{ID: "storage.swap", Category: "Storage", Title: "Swap", Status: Info,
				Detail: "Unencrypted swap is active (" + strings.Join(plain, ", ") + "). Unsealed keys in memory could be written to disk.",
				Fix:    "Optional: encrypted swap, zram, or no swap on a dedicated CA host."})
		}
	}
}

func (r *runner) kernel() {
	want := []struct {
		key, val, why string
	}{
		{"kernel.kptr_restrict", "1", "hide kernel addresses"},
		{"kernel.dmesg_restrict", "1", "restrict the kernel log to root"},
		{"kernel.unprivileged_bpf_disabled", "1", "no unprivileged BPF"},
		{"net.ipv4.tcp_syncookies", "1", "SYN flood protection"},
		{"net.ipv4.conf.all.accept_redirects", "0", "ignore ICMP redirects"},
		{"net.ipv4.conf.all.send_redirects", "0", "do not send ICMP redirects"},
		{"net.ipv4.conf.all.rp_filter", "1", "reverse path filtering"},
		{"fs.protected_symlinks", "1", "symlink protection"},
		{"fs.protected_hardlinks", "1", "hardlink protection"},
	}
	var bad, fix []string
	for _, w := range want {
		s, err := r.read("/proc/sys/" + strings.ReplaceAll(w.key, ".", "/"))
		if err != nil {
			continue
		}
		v := strings.TrimSpace(s)
		ok := v == w.val
		if w.val == "1" && (w.key == "kernel.unprivileged_bpf_disabled" || w.key == "net.ipv4.conf.all.rp_filter" || w.key == "kernel.kptr_restrict") {
			ok = v != "0"
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("%s = %s (%s)", w.key, v, w.why))
			fix = append(fix, w.key+" = "+w.val)
		}
	}
	c := Check{ID: "kernel.sysctl", Category: "Kernel", Title: "Kernel settings", Status: Pass, Detail: "Recommended values are set."}
	if len(bad) > 0 {
		c.Status, c.Detail = Info, strings.Join(bad, "; ")
		c.Fix = "Create /etc/sysctl.d/90-hardening.conf with\n  " + strings.Join(fix, "\n  ") + "\nand run: sudo sysctl --system"
		if r.inCT {
			c.Fix = "These are set on the container host."
		}
	}
	r.add(c)
}

// ---------------------------------------------------------------------------
// Helpers and persistence

func nz(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Write stores the report next to Iridium's data, readable by the service
// user (the owner of dataDir).
func Write(rep Report, dataDir string) (string, error) {
	p := filepath.Join(dataDir, "host-check.json")
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	if fi, err := os.Stat(dataDir); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			os.Chown(tmp, int(st.Uid), int(st.Gid))
		}
	}
	return p, os.Rename(tmp, p)
}

// Load reads a stored report.
func Load(dataDir string) (Report, error) {
	var rep Report
	b, err := os.ReadFile(filepath.Join(dataDir, "host-check.json"))
	if err != nil {
		return rep, err
	}
	return rep, json.Unmarshal(b, &rep)
}

// Text renders a report for the terminal.
func Text(rep Report) string {
	var b strings.Builder
	label := map[string]string{Pass: " OK ", Warn: "WARN", Fail: "FAIL", Info: "NOTE", Skip: "SKIP"}
	fmt.Fprintf(&b, "Iridium host check - %s - %s\n", rep.Host, nz(rep.OS.Name, "unknown OS"))
	m := rep.Counts()
	fmt.Fprintf(&b, "Score %d/100: %d ok, %d recommended, %d action required, %d notes\n", rep.Score(), m[Pass], m[Warn], m[Fail], m[Info])
	for _, cat := range rep.Categories() {
		fmt.Fprintf(&b, "\n%s\n", cat)
		for _, c := range rep.In(cat) {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", label[c.Status], c.Title, c.Detail)
			if c.Fix != "" && (c.Status == Warn || c.Status == Fail) {
				for _, l := range strings.Split(c.Fix, "\n") {
					fmt.Fprintf(&b, "         %s\n", l)
				}
			}
		}
	}
	return b.String()
}

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, errors.New("odd length")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func decodeB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// SystemLines returns one line per failed check of the stored report; each
// finding is repeated at most once per ISO week.
func SystemLines(dataDir string, now time.Time) (lines, keys []string) {
	rep, err := Load(dataDir)
	if err != nil {
		return nil, nil
	}
	y, w := now.ISOWeek()
	for _, c := range rep.Checks {
		if c.Status == Fail {
			lines = append(lines, fmt.Sprintf("Host check on %s: %s - %s", rep.Host, c.Title, c.Detail))
			keys = append(keys, fmt.Sprintf("host:%s:%d-%02d", c.ID, y, w))
		}
	}
	return lines, keys
}
