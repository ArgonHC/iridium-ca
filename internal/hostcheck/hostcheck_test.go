package hostcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func find(rep Report, id string) Check {
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	return Check{}
}

func TestHostCheckFixture(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/os-release", "PRETTY_NAME=\"Rocky Linux 9.5 (Blue Onyx)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n")
	write(t, root, "/usr/sbin/sshd", "")
	write(t, root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\nMatch User backup\n  PasswordAuthentication no\n")
	write(t, root, "/etc/ssh/sshd_config.d/50-redhat.conf", "ChallengeResponseAuthentication no\nX11Forwarding yes\n")
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:998:998::/var/lib/svc:/sbin/nologin\n")
	write(t, root, "/etc/shadow", "root:$6$x:1::::::\ntoor::1::::::\nalice:$6$y:1::::::\n")
	write(t, root, "/home/alice/.ssh/authorized_keys", "from=\"10.0.0.0/8\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJm9 alice@laptop\nssh-dss AAAAB3NzaC1kc3MAAACBAP alice@old\n")
	write(t, root, "/etc/sudoers.d/alice", "alice ALL=(ALL) NOPASSWD: ALL\n")
	write(t, root, "/sys/fs/selinux/enforce", "0\n")
	write(t, root, "/proc/sys/net/ipv4/tcp_syncookies", "0\n")
	write(t, root, "/proc/sys/kernel/kptr_restrict", "1\n")
	write(t, root, "/proc/net/tcp", "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n   1: 0100007F:1F90 00000000:0000 0A\n")
	write(t, root, "/etc/iridium/iridium.toml", "")
	os.Chmod(filepath.Join(root, "/etc/iridium/iridium.toml"), 0o666)

	rep := Run(Options{Root: root, ConfigPath: "/etc/iridium/iridium.toml", Ports: []int{8443, 9443, 80}})
	if !rep.OS.Supported || rep.OS.Family != "rhel" {
		t.Fatalf("os: %+v", rep.OS)
	}
	expect := map[string]string{
		"ssh.password": Warn, "ssh.root": Fail, "ssh.keys": Pass, "ssh.weak_keys": Warn, "ssh.settings": Info,
		"accounts.uid0": Fail, "accounts.empty": Fail, "accounts.sudo": Info, "system.mac": Warn, "kernel.sysctl": Info,
		"iridium.config": Fail, "net.listen": Info, "system.os": Pass,
	}
	for id, want := range expect {
		if got := find(rep, id); got.Status != want {
			t.Errorf("%s: status %q, want %q (%s)", id, got.Status, want, got.Detail)
		}
	}
	if d := find(rep, "net.listen").Detail; !strings.Contains(d, "22") || strings.Contains(d, "8080") {
		t.Errorf("listening: %s", d)
	}
	if d := find(rep, "kernel.sysctl").Detail; !strings.Contains(d, "tcp_syncookies") || strings.Contains(d, "kptr") {
		t.Errorf("sysctl: %s", d)
	}
	if rep.Score() >= 100 || !strings.Contains(Text(rep), "[FAIL] Root login over SSH") {
		t.Errorf("text:\n%s", Text(rep))
	}
	// round trip
	dir := t.TempDir()
	if _, err := Write(rep, dir); err != nil {
		t.Fatal(err)
	}
	back, err := Load(dir)
	if err != nil || len(back.Checks) != len(rep.Checks) {
		t.Fatal("load", err)
	}
}

func TestHardenedSSH(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/os-release", "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n")
	write(t, root, "/usr/sbin/sshd", "")
	write(t, root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n")
	write(t, root, "/etc/ssh/sshd_config.d/10-hardening.conf", "PasswordAuthentication no\nPermitRootLogin no\nTrustedUserCAKeys /etc/ssh/iridium_user_ca.pub\n")
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	write(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	write(t, root, "/usr/bin/unattended-upgrade", "")
	rep := Run(Options{Root: root})
	for id, want := range map[string]string{"ssh.password": Pass, "ssh.root": Pass, "ssh.keys": Pass, "ssh.ca": Pass, "updates.auto": Pass} {
		if got := find(rep, id); got.Status != want {
			t.Errorf("%s: %q, want %q (%s)", id, got.Status, want, got.Detail)
		}
	}
	if !IsSupported("ubuntu", "24.04") || IsSupported("ubuntu", "20.04") || !IsSupported("opensuse-leap", "16.0") || IsSupported("debian", "11") {
		t.Error("supported list")
	}
	if Family("almalinux", "rhel centos fedora") != "rhel" || Family("sles", "suse") != "suse" || Family("ubuntu", "debian") != "debian" {
		t.Error("family")
	}
}
