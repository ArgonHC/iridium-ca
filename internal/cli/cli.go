// Package cli implements the iridium command line.
package cli

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/app"
	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/hostcheck"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/offline"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
	"github.com/ArgonHC/iridium-ca/internal/web"
)

const defaultConfig = "/etc/iridium/iridium.toml"

const usage = `Iridium — self-hosted certificate authority

Usage: iridium [--config FILE] <command> [arguments]

Service
  serve                      run the service (used by systemd)
  setup                      initialise a new installation (interactive)
  migrate                    apply store migrations (run by update.sh)
  doctor                     check the installation and print findings
  host-check [--write]       check the host's hardening (SSH, firewall, updates, ...)
  update-check               ask GitHub whether a newer release exists
  version                    print version information

Maintenance (stop the service first: systemctl stop iridium)
  backup create [--output F] write a backup (works while the service runs)
  backup list                list backups in the backup directory
  backup verify FILE         check that a backup is complete and readable
  backup restore FILE        replace the data directory with a backup
  recover-app-key            recover the app key with the unseal passphrase/recovery key
  user list                  list users
  user reset-password NAME   set a new password
  user reset-2fa NAME        remove a user's TOTP enrolment
  user unlock NAME           re-enable a disabled or locked user
  user add-super-admin NAME  create an additional super admin (break glass)
  audit verify               verify the tamper-evident audit chain
  keyslot list               list master key slots
  keyslot add-credential     create a systemd-creds unseal credential (auto-unseal)
  keyslot remove ID          remove a credential slot (disables that auto-unseal credential)
  gen-app-key [--output F]   generate a random 32-byte key (hex)
  token create --user NAME --name LABEL [--days N]
                             create an API token (printed once)
  check-name NAME            check whether NAME is a good pki_host

Offline root (air-gapped machine, no configuration needed)
  offline init --dir D ...   create an offline root vault
  offline inspect-csr FILE   show what a CSR asks for
  offline sign --dir D --csr FILE [--days N] [--permit-dns a,b]
  offline revoke --dir D --serial HEX --reason N
  offline crl --dir D        re-sign the CRL (do this before it expires)
  offline list --dir D       list certificates signed by the vault

Run 'iridium <command> -h' for the flags of a command.
`

// Main runs the CLI and returns the exit code.
func Main(args []string) int {
	global := flag.NewFlagSet("iridium", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	cfgPath := global.String("config", envOr("IRIDIUM_CONFIG", defaultConfig), "configuration file")
	if err := global.Parse(args); err != nil || global.NArg() == 0 {
		fmt.Fprint(os.Stderr, usage)
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := global.Args()
	cmd, rest := rest[0], rest[1:]
	if len(rest) > 0 && (cmd == "backup" || cmd == "user" || cmd == "audit" || cmd == "keyslot" || cmd == "offline" || cmd == "token") {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	ctx := &cmdCtx{cfgPath: *cfgPath}
	run, ok := commands[cmd]
	if !ok {
		if cmd == "help" || cmd == "-h" || cmd == "--help" {
			fmt.Fprint(os.Stdout, usage)
			return 0
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err := run(ctx, rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if errors.Is(err, app.ErrNotSetup) {
			fmt.Fprintln(os.Stderr, "error:", err)
			return app.ExitNotSetup
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

type cmdCtx struct {
	cfgPath string
	cfg     *config.Config
}

var commands map[string]func(*cmdCtx, []string) error

func init() {
	commands = map[string]func(*cmdCtx, []string) error{
		"serve": cmdServe, "setup": cmdSetup, "migrate": cmdMigrate, "doctor": cmdDoctor, "version": cmdVersion,
		"backup create": cmdBackupCreate, "backup list": cmdBackupList, "backup verify": cmdBackupVerify, "backup restore": cmdBackupRestore,
		"recover-app-key": cmdRecoverAppKey, "gen-app-key": cmdGenAppKey,
		"user list": cmdUserList, "user reset-password": cmdUserAction("reset-password"), "user reset-2fa": cmdUserAction("reset-2fa"),
		"user unlock": cmdUserAction("enable"), "user add-super-admin": cmdAddSuperAdmin,
		"audit verify": cmdAuditVerify, "keyslot list": cmdKeyslotList, "keyslot add-credential": cmdKeyslotAddCredential,
		"keyslot remove": cmdKeyslotRemove, "is-setup": cmdIsSetup,
		"token create": cmdTokenCreate, "check-name": cmdCheckName,
		"offline init": cmdOfflineInit, "offline inspect-csr": cmdOfflineInspect, "offline sign": cmdOfflineSign,
		"offline revoke": cmdOfflineRevoke, "offline crl": cmdOfflineCRL, "offline list": cmdOfflineList,
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("iridium "+name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func (c *cmdCtx) config() (*config.Config, error) {
	if c.cfg != nil {
		return c.cfg, nil
	}
	cfg, err := config.Load(c.cfgPath)
	if err != nil {
		return nil, err
	}
	c.cfg = cfg
	return cfg, nil
}

var cliActor = core.Actor{Type: "cli", ID: "cli", Name: "cli:" + currentUser(), Role: core.RoleSuperAdmin}

func currentUser() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return strconv.Itoa(os.Getuid())
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// openCore opens the store for writing. The service must be stopped.
func (c *cmdCtx) openCore(appKeyFlag string) (*core.Core, func(), error) {
	cfg, err := c.config()
	if err != nil {
		return nil, nil, err
	}
	key, err := app.LoadAppKey(cfg, appKeyFlag)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.Open(cfg.DataDir)
	if errors.Is(err, store.ErrLocked) {
		return nil, nil, errors.New("the data directory is in use; stop the service first: systemctl stop iridium")
	}
	if err != nil {
		return nil, nil, err
	}
	co, err := core.New(db, cfg, key, quietLogger())
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return co, func() { db.Close(); fixOwnership(cfg.DataDir) }, nil
}

// fixOwnership gives files created by root back to the owner of the data directory.
func fixOwnership(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return
	}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(p, int(sys.Uid), int(sys.Gid))
		}
		return nil
	})
}

// --- service -----------------------------------------------------------------

func cmdServe(c *cmdCtx, args []string) error {
	fs := newFlags("serve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	log := app.NewLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return app.Serve(ctx, cfg, c.cfgPath, log)
}

func cmdVersion(c *cmdCtx, args []string) error {
	fmt.Printf("iridium %s (commit %s)\n", buildinfo.Version, buildinfo.Commit)
	return nil
}

func cmdMigrate(c *cmdCtx, args []string) error {
	fs := newFlags("migrate")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	if err := co.Migrate(); err != nil {
		return err
	}
	fmt.Println("store schema is up to date (v" + strconv.Itoa(core.SchemaVersion) + ")")
	return nil
}

func cmdGenAppKey(c *cmdCtx, args []string) error {
	fs := newFlags("gen-app-key")
	out := fs.String("output", "", "write to this file (mode 0600) instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	k := hex.EncodeToString(keystore.RandomKey()) + "\n"
	if *out == "" {
		fmt.Print(k)
		return nil
	}
	return os.WriteFile(*out, []byte(k), 0o600)
}

func cmdSetup(c *cmdCtx, args []string) error {
	fs := newFlags("setup")
	admin := fs.String("admin", "", "username of the first super admin")
	topo := fs.String("topology", "", "two-tier (default), single-tier or offline-root")
	org := fs.String("org", "", "organisation name used in CA subjects")
	domains := fs.String("domains", "", "optional comma-separated domains the system tenant may issue for")
	keyType := fs.String("root-key-type", pki.KeyECP384, "root key type")
	recoveryOut := fs.String("recovery-key-file", "", "also write the recovery key to this file (mode 0600)")
	yes := fs.Bool("yes", false, "do not wait for confirmation after showing the recovery key")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	if err := co.Migrate(); err != nil {
		return err
	}
	if co.IsSetup() {
		return errors.New("this installation is already initialised")
	}
	interactive := isTerminal(os.Stdin.Fd())
	if warns := pkiHostWarnings(c.cfg.PKIHost); len(warns) > 0 {
		fmt.Fprintf(os.Stderr, "\nWarnings about server.pki_host = %q:\n", c.cfg.PKIHost)
		for _, w := range warns {
			fmt.Fprintln(os.Stderr, "  - "+w)
		}
		fmt.Fprintln(os.Stderr, "The name is written into every certificate (CRL and AIA URLs) and cannot be changed later.\nChange it in "+c.cfgPath+" now if needed.")
		if interactive && !strings.EqualFold(readLine("Continue with this name? (yes/no)", "no"), "yes") {
			return errors.New("aborted: edit server.pki_host and run setup again")
		}
	}
	if interactive {
		fmt.Fprintf(os.Stderr, "\nIridium setup for %s\n\n", c.cfg.PKIHost)
		fmt.Fprintln(os.Stderr, "Topologies:\n  two-tier     online root (separate passphrase) + issuing CA  [recommended]\n  offline-root root lives on an air-gapped machine ('iridium offline'); import it later\n  single-tier  one CA signs leaves directly (labs only)")
	}
	if *topo == "" {
		*topo = core.TopologyTwoTier
		if interactive {
			*topo = readLine("Topology", core.TopologyTwoTier)
		}
	}
	if *org == "" {
		*org = "Iridium"
		if interactive {
			*org = readLine("Organisation name", "Iridium")
		}
	}
	if *admin == "" {
		*admin = "admin"
		if interactive {
			*admin = readLine("Super admin username", "admin")
		}
	}
	pw, err := secretFromEnvOrPrompt("IRIDIUM_ADMIN_PASSWORD", "Password for "+*admin+" (12+ characters)", true)
	if err != nil {
		return err
	}
	if interactive {
		fmt.Fprintln(os.Stderr, "\nThe unseal passphrase decrypts the CA keys after every restart (16+ characters).")
	}
	pass, err := secretFromEnvOrPrompt("IRIDIUM_UNSEAL_PASSPHRASE", "Unseal passphrase", true)
	if err != nil {
		return err
	}
	rootPass := ""
	if *topo == core.TopologyTwoTier {
		if interactive {
			fmt.Fprintln(os.Stderr, "\nThe root passphrase is needed only to sign intermediate CAs and root CRLs (16+ characters, different).")
		}
		if rootPass, err = secretFromEnvOrPrompt("IRIDIUM_ROOT_PASSPHRASE", "Root passphrase", true); err != nil {
			return err
		}
	}
	var dl []string
	for _, d := range strings.Split(*domains, ",") {
		if d = strings.TrimSpace(d); d != "" {
			dl = append(dl, d)
		}
	}
	fmt.Fprintln(os.Stderr, "\nDeriving keys and creating the CA hierarchy …")
	rk, err := co.Setup(core.SetupParams{AdminUsername: *admin, AdminPassword: pw, Passphrase: pass, RootPassphrase: rootPass,
		Topology: *topo, OrgName: *org, RootKeyType: *keyType, AllowedDomains: dl})
	if err != nil {
		return err
	}
	if *topo != core.TopologyOffline {
		if res, err := co.IssueServiceCert(web.ServiceNames(c.cfg)); err == nil {
			kd, _ := pki.MarshalPrivateKey(res.Key)
			co.SaveServiceTLS(core.ServiceChain(res), kd, true)
		} else {
			fmt.Fprintln(os.Stderr, "note: service certificate stays self-signed for now:", err)
		}
	}
	if *recoveryOut != "" {
		if err := os.WriteFile(*recoveryOut, []byte(rk+"\n"), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf(`
==============================================================================
 RECOVERY KEY — store it offline (password manager, printed in a safe).
 It unseals Iridium and restores backups if the passphrase is lost.
 It is shown only once.

   %s
==============================================================================
`, rk)
	if interactive && !*yes {
		readLine("\nPress Enter once the recovery key is stored safely", "")
	}
	for _, ca := range co.CAsOf(core.SystemTenantID) {
		if ca.Kind == core.KindRoot && len(ca.CertDER) > 0 {
			fmt.Printf("\nRoot CA %q\n  SHA-256 fingerprint %s\n  download: %s/ca/system/%s.crt\n", ca.Name,
				pki.Fingerprint(pki.CertFingerprint(ca.CertDER)), c.cfg.RepoBaseURL, ca.Slug)
		}
	}
	fmt.Printf(`
Setup complete.
  Admin UI:   %s   (user %q; you will enrol TOTP at first login)
  Repository: %s
Next: systemctl start iridium, open the UI and unseal with the unseal passphrase.
`, c.cfg.AdminBaseURL, *admin, c.cfg.RepoBaseURL)
	if *topo == core.TopologyOffline {
		fmt.Println("Offline root: run 'iridium offline init' on the air-gapped machine, then import the root in the UI (CAs › Import root).")
	}
	return nil
}

// --- backup ------------------------------------------------------------------

func readConfigBytes(path string) map[string][]byte {
	extra := map[string][]byte{}
	if b, err := os.ReadFile(path); err == nil {
		extra["iridium.toml"] = b
	}
	return extra
}

func cmdBackupCreate(c *cmdCtx, args []string) error {
	fs := newFlags("backup create")
	out := fs.String("output", "", "file to write (default: timestamped file in the backup directory)")
	reason := fs.String("reason", "manual", "label used in the file name (manual, pre-update, …)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.Open(cfg.DataDir)
	running := errors.Is(err, store.ErrLocked)
	if running {
		db, err = store.OpenReadOnly(cfg.DataDir)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	path := *out
	if path == "" {
		if err := os.MkdirAll(cfg.BackupDir, 0o700); err != nil {
			return err
		}
		path = filepath.Join(cfg.BackupDir, fmt.Sprintf("iridium-%s-%s.tar.gz", time.Now().UTC().Format("20060102T150405Z"), *reason))
	}
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := core.WriteBackup(db, f, buildinfo.Version, cfg.PKIHost, readConfigBytes(c.cfgPath)); err != nil {
		f.Close()
		os.Remove(path + ".tmp")
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	f.Close()
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	if !running {
		db.Close()
		fixOwnership(cfg.DataDir)
	}
	fmt.Println(path)
	return nil
}

func cmdBackupList(c *cmdCtx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(cfg.BackupDir, "iridium-*.tar.gz"))
	sort.Strings(files)
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FILE\tSIZE\tMODIFIED")
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			fmt.Fprintf(tw, "%s\t%d KiB\t%s\n", f, st.Size()/1024, st.ModTime().Format("2006-01-02 15:04"))
		}
	}
	return tw.Flush()
}

// loadBackup reads and validates an archive and restores it into a temp dir.
func loadBackup(path string) (core.BackupManifest, map[string][]byte, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return core.BackupManifest{}, nil, "", err
	}
	defer f.Close()
	m, files, err := core.ReadBackup(f)
	if err != nil {
		return m, nil, "", err
	}
	tmp, err := os.MkdirTemp("", "iridium-restore-")
	if err != nil {
		return m, nil, "", err
	}
	if err := store.RestoreSnapshot(tmp, bytes.NewReader(files["snapshot.json"])); err != nil {
		os.RemoveAll(tmp)
		return m, nil, "", err
	}
	return m, files, tmp, nil
}

func cmdBackupVerify(c *cmdCtx, args []string) error {
	fs := newFlags("backup verify")
	akf := fs.String("app-key-file", "", "app key file (to verify the audit chain)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: iridium backup verify FILE")
	}
	m, _, tmp, err := loadBackup(fs.Arg(0))
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	db, err := store.OpenReadOnly(tmp)
	if err != nil {
		return err
	}
	defer db.Close()
	counts := map[string]int{}
	db.View(func(tx *store.Tx) error {
		for _, t := range []string{"tenants", "users", "cas", "certs", "audit"} {
			counts[t] = tx.Count(t)
		}
		return nil
	})
	fmt.Printf("backup %s\n  created  %s by %s for %s (schema v%d)\n  tenants %d, users %d, CAs %d, certificates %d, audit entries %d\n",
		filepath.Base(fs.Arg(0)), m.Created.Format(time.RFC3339), m.Version, m.PKIHost, m.Schema,
		counts["tenants"], counts["users"], counts["cas"], counts["certs"], counts["audit"])
	if cfg, err := c.config(); err == nil {
		if key, err := app.LoadAppKey(cfg, *akf); err == nil {
			if n, err := core.VerifyAuditChain(db, key); err != nil {
				fmt.Printf("  audit chain: NOT verified with this host's app key (%v)\n", err)
			} else {
				fmt.Printf("  audit chain: %d entries verified\n", n)
			}
		}
	}
	fmt.Println("OK")
	return nil
}

func cmdBackupRestore(c *cmdCtx, args []string) error {
	fs := newFlags("backup restore")
	force := fs.Bool("force", false, "do not ask for confirmation")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: iridium backup restore FILE")
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	if db, err := store.Open(cfg.DataDir); errors.Is(err, store.ErrLocked) {
		return errors.New("the service is running; stop it first: systemctl stop iridium")
	} else if err == nil {
		db.Close()
	}
	m, _, tmp, err := loadBackup(fs.Arg(0))
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	fmt.Printf("Restoring backup from %s (%s, schema v%d) into %s.\n", m.Created.Format(time.RFC3339), m.PKIHost, m.Schema, cfg.DataDir)
	if !*force {
		if !isTerminal(os.Stdin.Fd()) {
			return errors.New("refusing to restore without --force when stdin is not a terminal")
		}
		if readLine("The current data directory will be moved aside. Type 'restore' to continue", "") != "restore" {
			return errors.New("aborted")
		}
	}
	// Decide whether the app key of this host matches the backup.
	needKey := true
	if key, err := app.LoadAppKey(cfg, *akf); err == nil {
		tdb, err := store.OpenReadOnly(tmp)
		if err == nil {
			_, verr := core.VerifyAuditChain(tdb, key)
			tdb.Close()
			needKey = verr != nil
		}
	}
	var recovered []byte
	if needKey {
		fmt.Println("The backup was made with a different app key (e.g. a new machine). It is recovered from the backup.")
		secret, err := secretFromEnvOrPrompt("IRIDIUM_UNSEAL_SECRET", "Unseal passphrase or recovery key of the backup", false)
		if err != nil {
			return err
		}
		tdb, err := store.OpenReadOnly(tmp)
		if err != nil {
			return err
		}
		recovered, err = core.RecoverAppKey(tdb, secret)
		tdb.Close()
		if err != nil {
			return fmt.Errorf("recovering the app key: %w", err)
		}
	}
	parent := filepath.Dir(cfg.DataDir)
	aside := filepath.Join(parent, filepath.Base(cfg.DataDir)+".pre-restore-"+time.Now().UTC().Format("20060102T150405Z"))
	owner, _ := os.Stat(cfg.DataDir)
	if _, err := os.Stat(cfg.DataDir); err == nil {
		if err := os.Rename(cfg.DataDir, aside); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if owner != nil {
		if sys, ok := owner.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			os.Chown(cfg.DataDir, int(sys.Uid), int(sys.Gid))
		}
	}
	f, err := os.Open(filepath.Join(tmp, "snapshot.json"))
	if err != nil {
		return err
	}
	defer f.Close()
	if err := store.RestoreSnapshot(cfg.DataDir, f); err != nil {
		return err
	}
	fixOwnership(cfg.DataDir)
	if recovered != nil {
		if err := app.WriteAppKey(cfg, *akf, recovered); err != nil {
			return fmt.Errorf("data restored, but writing the app key failed: %w (use 'iridium recover-app-key')", err)
		}
		fmt.Println("App key restored.")
	}
	fmt.Printf("Restore complete. The previous data is in %s.\nNext: iridium migrate && systemctl start iridium, then unseal in the UI.\n", aside)
	return nil
}

func cmdRecoverAppKey(c *cmdCtx, args []string) error {
	fs := newFlags("recover-app-key")
	out := fs.String("output", "", "write the key here instead of the configured location ('-' = stdout)")
	from := fs.String("backup", "", "recover from this backup instead of the data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	dir := cfg.DataDir
	if *from != "" {
		_, _, tmp, err := loadBackup(*from)
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		dir = tmp
	}
	db, err := store.OpenReadOnly(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	secret, err := secretFromEnvOrPrompt("IRIDIUM_UNSEAL_SECRET", "Unseal passphrase or recovery key", false)
	if err != nil {
		return err
	}
	key, err := core.RecoverAppKey(db, secret)
	if err != nil {
		return err
	}
	if *out == "-" {
		fmt.Println(hex.EncodeToString(key))
		return nil
	}
	if err := app.WriteAppKey(cfg, *out, key); err != nil {
		return err
	}
	fmt.Println("app key written")
	return nil
}

// --- users and audit -----------------------------------------------------------

func cmdUserList(c *cmdCtx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	users, _ := func() ([]core.User, error) {
		var out []core.User
		err := db.View(func(tx *store.Tx) error {
			var err error
			out, err = store.All[core.User](tx, "users", nil)
			return err
		})
		return out, err
	}()
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tROLE\tTENANT\tSTATUS\tTOTP\tLAST LOGIN")
	for _, u := range users {
		last := "-"
		if !u.LastLogin.IsZero() {
			last = u.LastLogin.Format("2006-01-02 15:04")
		}
		tenant := u.TenantID
		if tenant == "" {
			tenant = "(all)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", u.Username, u.Role, tenant, u.Status, u.TOTPEnabled, last)
	}
	return tw.Flush()
}

func cmdUserAction(action string) func(*cmdCtx, []string) error {
	return func(c *cmdCtx, args []string) error {
		fs := newFlags("user " + action)
		akf := fs.String("app-key-file", "", "app key file")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: iridium user " + action + " USERNAME")
		}
		co, done, err := c.openCore(*akf)
		if err != nil {
			return err
		}
		defer done()
		u, err := co.UserByName(fs.Arg(0))
		if err != nil {
			return fmt.Errorf("user %q not found", fs.Arg(0))
		}
		value := ""
		if action == "reset-password" {
			if value, err = secretFromEnvOrPrompt("IRIDIUM_NEW_PASSWORD", "New password for "+u.Username, true); err != nil {
				return err
			}
		}
		if err := co.UserAdminAction(cliActor, u.ID, action, value); err != nil {
			return err
		}
		fmt.Printf("%s: %s done\n", u.Username, action)
		return nil
	}
}

func cmdAddSuperAdmin(c *cmdCtx, args []string) error {
	fs := newFlags("user add-super-admin")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: iridium user add-super-admin USERNAME")
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	pw, err := secretFromEnvOrPrompt("IRIDIUM_NEW_PASSWORD", "Password for "+fs.Arg(0), true)
	if err != nil {
		return err
	}
	if _, err := co.CreateUser(cliActor, core.UserInput{Username: fs.Arg(0), Password: pw, Role: core.RoleSuperAdmin}); err != nil {
		return err
	}
	fmt.Println("super admin created; TOTP enrolment is required at first login")
	return nil
}

func cmdAuditVerify(c *cmdCtx, args []string) error {
	fs := newFlags("audit verify")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		return err
	}
	key, err := app.LoadAppKey(cfg, *akf)
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	n, err := core.VerifyAuditChain(db, key)
	if err != nil {
		return fmt.Errorf("audit chain INVALID after %d entries: %w", n, err)
	}
	fmt.Printf("audit chain OK: %d entries verified\n", n)
	return nil
}

// --- key slots -------------------------------------------------------------------

func cmdKeyslotList(c *cmdCtx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	co, err := core.New(db, cfg, make([]byte, 32), quietLogger())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tLABEL\tCREATED")
	for _, s := range co.Slots() {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.ID, s.Kind, s.Label, s.Created.Format("2006-01-02"))
	}
	return tw.Flush()
}

func cmdKeyslotAddCredential(c *cmdCtx, args []string) error {
	fs := newFlags("keyslot add-credential")
	out := fs.String("output", "/etc/iridium/credentials/iridium-unseal.cred", "encrypted credential to write")
	withKey := fs.String("with-key", "auto", "systemd-creds --with-key value: tpm2, host+tpm2, host or auto")
	plain := fs.Bool("plain", false, "write the raw secret (hex) instead of a systemd-creds credential (tests, containers)")
	label := fs.String("label", "systemd credential", "slot label")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	secret, err := secretFromEnvOrPrompt("IRIDIUM_UNSEAL_SECRET", "Unseal passphrase or recovery key", false)
	if err != nil {
		return err
	}
	if err := co.Unseal(cliActor, secret); err != nil {
		return err
	}
	raw, err := co.AddCredentialSlot(cliActor, *label)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	if *plain {
		if err := os.WriteFile(*out, []byte(hex.EncodeToString(raw)+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("raw unseal credential written to %s (protect it like the passphrase)\n", *out)
		return nil
	}
	cmd := exec.Command("systemd-creds", "encrypt", "--name=iridium-unseal", "--with-key="+*withKey, "-", *out)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(raw))
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd-creds encrypt: %w (the new slot exists; remove it in the UI if you abandon auto-unseal)", err)
	}
	fmt.Printf("credential written to %s\nAdd to the unit (scripts/enable-auto-unseal.sh does this):\n  LoadCredentialEncrypted=iridium-unseal:%s\n", *out, *out)
	return nil
}

func cmdKeyslotRemove(c *cmdCtx, args []string) error {
	fs := newFlags("keyslot remove")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: iridium keyslot remove ID")
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	if err := co.RemoveCredentialSlot(cliActor, fs.Arg(0)); err != nil {
		return err
	}
	fmt.Println("slot removed")
	return nil
}

// cmdIsSetup exits 0 when the installation is initialised (used by scripts).
func cmdIsSetup(c *cmdCtx, args []string) error {
	cfg, err := c.config()
	if err != nil {
		return err
	}
	db, err := store.OpenReadOnly(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	co, err := core.New(db, cfg, make([]byte, 32), quietLogger())
	if err != nil {
		return err
	}
	if !co.IsSetup() {
		return errors.New("not initialised")
	}
	return nil
}

// --- doctor ------------------------------------------------------------------------

func cmdDoctor(c *cmdCtx, args []string) error {
	fs := newFlags("doctor")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	problems := 0
	report := func(ok bool, warnOnly bool, format string, a ...any) {
		mark := "ok  "
		if !ok {
			if warnOnly {
				mark = "WARN"
			} else {
				mark = "FAIL"
				problems++
			}
		}
		fmt.Printf("[%s] %s\n", mark, fmt.Sprintf(format, a...))
	}
	fmt.Printf("iridium %s doctor\n", buildinfo.Version)
	cfg, err := c.config()
	report(err == nil, false, "configuration %s %s", c.cfgPath, errText(err))
	if err != nil {
		return errors.New("fix the configuration first")
	}
	report(cfg.PKIHost != "pki.example.internal", true, "server.pki_host = %s", cfg.PKIHost)
	if st, err := os.Stat(cfg.DataDir); err != nil {
		report(false, false, "data directory %s: %v", cfg.DataDir, err)
	} else {
		report(st.Mode().Perm()&0o077 == 0, false, "data directory %s (mode %o, must not be accessible to group/others)", cfg.DataDir, st.Mode().Perm())
	}
	key, kerr := app.LoadAppKey(cfg, *akf)
	report(kerr == nil, false, "app key %s", errText(kerr))
	db, err := store.Open(cfg.DataDir)
	running := errors.Is(err, store.ErrLocked)
	if running {
		db, err = store.OpenReadOnly(cfg.DataDir)
	}
	report(err == nil, false, "store opens %s", errText(err))
	report(true, true, "service running: %v", running)
	if err != nil {
		return fmt.Errorf("%d problem(s)", problems+1)
	}
	defer db.Close()
	if key == nil {
		key = make([]byte, 32)
	}
	co, _ := core.New(db, cfg, key, quietLogger())
	serr := co.CheckSchema()
	report(serr == nil, false, "store schema %s", errText(serr))
	report(co.IsSetup(), false, "setup completed")
	if kerr == nil {
		n, err := core.VerifyAuditChain(db, key)
		report(err == nil, false, "audit chain (%d entries) %s", n, errText(err))
	}
	now := time.Now()
	report(now.Year() >= 2025, false, "system clock: %s", now.Format(time.RFC3339))
	for _, t := range co.Tenants(core.Actor{Type: "system"}) {
		for _, ca := range co.CAsOf(t.ID) {
			if ca.Status != core.StatusActive {
				continue
			}
			days := int(ca.NotAfter.Sub(now).Hours() / 24)
			report(days > 180, days > 30, "CA %s/%s expires in %d days", t.Slug, ca.Name, days)
			if crl, ok := co.LatestCRL(ca.ID); ok {
				left := crl.NextUpdate.Sub(now)
				report(left > 0, left > 0, "CRL of %s/%s next update %s", t.Slug, ca.Name, crl.NextUpdate.Format("2006-01-02 15:04"))
			} else {
				report(false, true, "CA %s/%s has no CRL yet", t.Slug, ca.Name)
			}
		}
	}
	if certPEM, _, caIssued, err := co.LoadServiceTLS(); err == nil {
		certs, _ := pki.ParseCerts(certPEM)
		if len(certs) > 0 {
			report(caIssued || cfg.TLSCertFile != "", true, "service TLS certificate %v, issued by the system CA: %v, expires %s",
				certs[0].DNSNames, caIssued, certs[0].NotAfter.Format("2006-01-02"))
		}
	}
	backups, _ := filepath.Glob(filepath.Join(cfg.BackupDir, "iridium-*.tar.gz"))
	sort.Strings(backups)
	if len(backups) == 0 {
		report(false, true, "no backups in %s yet", cfg.BackupDir)
	} else if st, err := os.Stat(backups[len(backups)-1]); err == nil {
		age := now.Sub(st.ModTime())
		report(age < 48*time.Hour, true, "latest backup %s (%s old)", filepath.Base(backups[len(backups)-1]), age.Round(time.Minute))
	}
	if _, err := exec.LookPath("systemd-creds"); err == nil {
		err := exec.Command("systemd-creds", "has-tpm2", "--quiet").Run()
		report(true, true, "TPM2 available for auto-unseal: %v", err == nil)
	}
	for _, w := range pkiHostWarnings(cfg.PKIHost) {
		report(false, true, "pki_host: %s", w)
	}
	if virt := containerType(); virt != "" {
		report(true, true, "running in a %s container", virt)
		if ok, detail := sandboxWorks(); !ok {
			report(false, false, "systemd sandboxing does not work here (%s): enable nesting (Proxmox: pct set <ID> --features nesting=1) or keep /etc/systemd/system/iridium.service.d/lxc.conf", detail)
		}
	}
	if rep, err := hostcheck.Load(cfg.DataDir); err == nil {
		n := rep.Counts()
		report(n[hostcheck.Fail] == 0, true, "host check of %s: %d action(s) required, %d recommendation(s) (details: sudo iridium host-check)",
			rep.Generated.Local().Format("2006-01-02 15:04"), n[hostcheck.Fail], n[hostcheck.Warn])
	} else {
		report(false, true, "no host security report yet: sudo iridium host-check --write")
	}
	if st := co.Settings(); st.RemoteURL != "" {
		rs := co.RemoteBackupStatus()
		report(!rs.LastSuccess.IsZero() && now.Sub(rs.LastSuccess) < 48*time.Hour, true, "remote backup copy: last success %s %s", rs.LastSuccess.Format("2006-01-02 15:04"), rs.LastError)
	}
	if !running {
		for _, l := range []struct{ name, addr string }{{"admin", cfg.AdminListen}, {"acme", cfg.ACMEListen}, {"repository", cfg.RepoListen}} {
			if l.addr == "" {
				continue
			}
			ln, err := net.Listen("tcp", l.addr)
			if err == nil {
				ln.Close()
			}
			report(err == nil, false, "%s listener %s can bind %s", l.name, l.addr, errText(err))
		}
	}
	if problems > 0 {
		return fmt.Errorf("%d problem(s) found", problems)
	}
	fmt.Println("no problems found")
	return nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return "— " + err.Error()
}

// --- offline root ------------------------------------------------------------------

func offlinePass(confirm bool) (string, error) {
	return secretFromEnvOrPrompt("IRIDIUM_OFFLINE_PASSPHRASE", "Vault passphrase", confirm)
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func cmdOfflineInit(c *cmdCtx, args []string) error {
	fs := newFlags("offline init")
	dir := fs.String("dir", "", "vault directory (e.g. on an encrypted USB stick)")
	cn := fs.String("cn", "Iridium Offline Root CA", "root common name")
	org := fs.String("org", "", "organisation")
	kt := fs.String("key-type", pki.KeyECP384, "key type: "+strings.Join(pki.AllKeyTypes, ", "))
	days := fs.Int("days", 7300, "validity in days")
	pathLen := fs.Int("pathlen", 1, "maximum path length below the root (-1 = unlimited)")
	repo := fs.String("repo-url", "", "public repository base URL of the online Iridium, e.g. http://pki.example.internal")
	tenant := fs.String("tenant", "system", "tenant slug the root will be imported into")
	slug := fs.String("slug", "offline-root", "CA slug to use when importing the root")
	crlDays := fs.Int("crl-days", 180, "CRL validity in days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--dir is required")
	}
	pass, err := offlinePass(true)
	if err != nil {
		return err
	}
	subj := pkix.Name{CommonName: *cn}
	if *org != "" {
		subj.Organization = []string{*org}
	}
	v, err := offline.Init(offline.InitParams{Dir: *dir, Subject: subj, KeyType: *kt, Days: *days, PathLen: *pathLen, Passphrase: pass,
		RepoURL: *repo, TenantSlug: *tenant, CASlug: *slug, CRLDays: *crlDays})
	if err != nil {
		return err
	}
	fmt.Printf("vault created in %s\n  root:        %s\n  SHA-256:     %s\n  CRL URL:     %s\nCopy out/root.crt and out/root.crl to the online Iridium (CAs › Import root, slug %q).\n",
		*dir, v.Cert.Subject, pki.Fingerprint(pki.CertFingerprint(v.Cert.Raw)), v.State.CRLURL, *slug)
	return nil
}

func cmdOfflineInspect(c *cmdCtx, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: iridium offline inspect-csr FILE")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	s, err := offline.DescribeCSR(b)
	if err != nil {
		return err
	}
	fmt.Print(s)
	return nil
}

func cmdOfflineSign(c *cmdCtx, args []string) error {
	fs := newFlags("offline sign")
	dir := fs.String("dir", "", "vault directory")
	csrPath := fs.String("csr", "", "CSR file exported from the online Iridium")
	days := fs.Int("days", 1825, "validity in days")
	pathLen := fs.Int("pathlen", 0, "path length of the intermediate (0 = may only issue leaves)")
	dns := fs.String("permit-dns", "", "comma-separated permitted DNS subtrees (name constraints)")
	ips := fs.String("permit-ip", "", "comma-separated permitted IP ranges (CIDR)")
	outName := fs.String("out", "", "output file name inside out/")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := offline.Open(*dir)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*csrPath)
	if err != nil {
		return err
	}
	desc, err := offline.DescribeCSR(b)
	if err != nil {
		return err
	}
	fmt.Print(desc)
	fmt.Printf("Will sign as a CA for %d days, pathlen %d, permitted DNS %v, IP %v.\n", *days, *pathLen, splitList(*dns), splitList(*ips))
	if !*yes && isTerminal(os.Stdin.Fd()) && readLine("Type 'sign' to continue", "") != "sign" {
		return errors.New("aborted")
	}
	pass, err := offlinePass(false)
	if err != nil {
		return err
	}
	cert, out, err := v.Sign(offline.SignParams{CSR: b, Passphrase: pass, Days: *days, PathLen: *pathLen, PermitDNS: splitList(*dns), PermitIP: splitList(*ips), OutName: *outName})
	if err != nil {
		return err
	}
	fmt.Printf("signed %s (serial %s)\n  -> %s (certificate + root)\nImport it in the online Iridium on the pending CA (Activate).\n", cert.Subject, pki.SerialHex(cert.SerialNumber), out)
	return nil
}

func cmdOfflineRevoke(c *cmdCtx, args []string) error {
	fs := newFlags("offline revoke")
	dir := fs.String("dir", "", "vault directory")
	serial := fs.String("serial", "", "serial number (hex)")
	reason := fs.Int("reason", 0, "RFC 5280 reason code (0 unspecified, 1 keyCompromise, 2 cACompromise, 3 affiliationChanged, 4 superseded, 5 cessationOfOperation)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := offline.Open(*dir)
	if err != nil {
		return err
	}
	pass, err := offlinePass(false)
	if err != nil {
		return err
	}
	if err := v.Revoke(*serial, *reason, pass); err != nil {
		return err
	}
	fmt.Printf("revoked; new CRL in %s — upload it in the online Iridium (CA page › Upload CRL)\n", filepath.Join(*dir, "out", "root.crl"))
	return nil
}

func cmdOfflineCRL(c *cmdCtx, args []string) error {
	fs := newFlags("offline crl")
	dir := fs.String("dir", "", "vault directory")
	days := fs.Int("days", 0, "validity in days (default: the vault's setting)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := offline.Open(*dir)
	if err != nil {
		return err
	}
	pass, err := offlinePass(false)
	if err != nil {
		return err
	}
	if err := v.CRL(pass, *days); err != nil {
		return err
	}
	fmt.Printf("CRL #%d valid until %s written to %s\n", v.State.CRLNumber, v.State.CRLNextUpdate.Format("2006-01-02"), filepath.Join(*dir, "out", "root.crl"))
	return nil
}

func cmdOfflineList(c *cmdCtx, args []string) error {
	fs := newFlags("offline list")
	dir := fs.String("dir", "", "vault directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := offline.Open(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("root %s\n  SHA-256 %s\n  expires %s\n  CRL #%d next update %s\n\n", v.Cert.Subject, pki.Fingerprint(pki.CertFingerprint(v.Cert.Raw)),
		v.Cert.NotAfter.Format("2006-01-02"), v.State.CRLNumber, v.State.CRLNextUpdate.Format("2006-01-02"))
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SERIAL\tSUBJECT\tEXPIRES\tSTATUS")
	for _, i := range v.State.Issued {
		st := "valid"
		if i.Revoked {
			st = "revoked (" + pki.ReasonLabel(i.Reason) + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", i.Serial, i.Subject, i.NotAfter.Format("2006-01-02"), st)
	}
	return tw.Flush()
}

// pkiHostWarnings lists problems with a pki_host value.
func pkiHostWarnings(host string) []string {
	var w []string
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	switch {
	case h == "pki.example.internal":
		w = append(w, "this is the example value from the template")
	case net.ParseIP(h) != nil:
		w = append(w, "an IP address: certificates and URLs break when the address changes; use a DNS name")
	case !strings.Contains(h, "."):
		w = append(w, "a single-label name: many clients cannot resolve it; use a full name like pki.home.arpa")
	case strings.HasSuffix(h, ".local"):
		w = append(w, ".local is reserved for mDNS (Bonjour/Avahi): macOS, iOS, many Linux desktops and partly Windows resolve it by multicast instead of DNS, so CRL downloads and the UI fail on some clients; prefer .internal, home.arpa or a subdomain you own")
	case strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home") || strings.HasSuffix(h, ".corp"):
		w = append(w, "an invented top-level domain; prefer .internal or home.arpa, which are reserved for private use")
	}
	if net.ParseIP(h) == nil && h != "" {
		addrs, err := net.LookupHost(h)
		if err != nil {
			w = append(w, "the name does not resolve here yet: create a DNS record before issuing certificates")
		} else if !isLocalAddr(addrs) {
			w = append(w, fmt.Sprintf("the name resolves to %v, which is not an address of this machine", addrs))
		}
	}
	return w
}

func isLocalAddr(addrs []string) bool {
	ifaces, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() {
			return true
		}
		for _, ia := range ifaces {
			if n, ok := ia.(*net.IPNet); ok && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func containerType() string {
	if b, err := os.ReadFile("/run/systemd/container"); err == nil {
		return strings.TrimSpace(string(b))
	}
	if out, err := exec.Command("systemd-detect-virt", "--container").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); v != "none" {
			return v
		}
	}
	return ""
}

// sandboxWorks starts a throw-away unit with the mount-namespace options of
// iridium.service; it fails in LXC containers without nesting.
func sandboxWorks() (bool, string) {
	if os.Geteuid() != 0 {
		return true, ""
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return true, ""
	}
	out, err := exec.Command("systemd-run", "--quiet", "--wait", "--collect", "-p", "PrivateTmp=yes", "-p", "ProtectSystem=strict",
		"-p", "ProtectHome=yes", "-p", "PrivateDevices=yes", "-p", "ProtectKernelTunables=yes", "/bin/true").CombinedOutput()
	if err != nil {
		return false, strings.TrimSpace(string(out)) + " " + err.Error()
	}
	return true, ""
}

func cmdCheckName(c *cmdCtx, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: iridium check-name NAME")
	}
	warns := pkiHostWarnings(args[0])
	if len(warns) == 0 {
		fmt.Println(args[0] + ": looks good")
		return nil
	}
	for _, w := range warns {
		fmt.Println("- " + w)
	}
	return errors.New("the name has problems")
}

func cmdTokenCreate(c *cmdCtx, args []string) error {
	fs := newFlags("token create")
	user := fs.String("user", "", "user the token acts as")
	name := fs.String("name", "", "label of the token")
	days := fs.Int("days", 0, "validity in days (0 = no expiry)")
	akf := fs.String("app-key-file", "", "app key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	co, done, err := c.openCore(*akf)
	if err != nil {
		return err
	}
	defer done()
	u, err := co.UserByName(*user)
	if err != nil {
		return fmt.Errorf("user %q not found", *user)
	}
	tok, _, err := co.CreateAPIToken(cliActor, u.ID, *name, *days)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}
