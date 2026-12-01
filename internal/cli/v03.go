package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/hostcheck"
	"github.com/ArgonHC/iridium-ca/internal/update"
)

func init() {
	commands["host-check"] = cmdHostCheck
	commands["update-check"] = cmdUpdateCheck
}

// cmdHostCheck inspects the host and recommends hardening steps.
func cmdHostCheck(c *cmdCtx, args []string) error {
	fs := newFlags("host-check")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	write := fs.Bool("write", false, "store the report for the web UI (Host security page)")
	quiet := fs.Bool("quiet", false, "print nothing (with --write)")
	strict := fs.Bool("strict", false, "exit with status 1 if a check requires action")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := c.config()
	if err != nil {
		cfg = config.Defaults() // the check is still useful without a configuration
	}
	bin, _ := os.Executable()
	if p, err := filepath.EvalSymlinks("/usr/local/bin/iridium"); err == nil {
		bin = p
	}
	cfgPath := c.cfgPath
	if _, err := os.Stat(cfgPath); err != nil {
		cfgPath = ""
	}
	rep := hostcheck.Run(hostcheck.Options{Version: buildinfo.Version, ConfigPath: cfgPath, DataDir: cfg.DataDir, BackupDir: cfg.BackupDir,
		Binary: bin, Ports: cfg.Ports()})
	if *write {
		p, err := hostcheck.Write(rep, cfg.DataDir)
		if err != nil {
			return fmt.Errorf("writing the report: %w", err)
		}
		if !*quiet && !*asJSON {
			fmt.Fprintln(os.Stderr, "report written to", p)
		}
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	case !*quiet:
		fmt.Print(hostcheck.Text(rep))
		if os.Geteuid() != 0 {
			fmt.Println("\nRun with sudo for complete results.")
		}
	}
	if *strict && rep.Counts()[hostcheck.Fail] > 0 {
		return fmt.Errorf("%d check(s) require action", rep.Counts()[hostcheck.Fail])
	}
	return nil
}

func cmdUpdateCheck(c *cmdCtx, args []string) error {
	fs := newFlags("update-check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo := "ArgonHC/iridium-ca"
	if cfg, err := c.config(); err == nil && cfg.UpdateRepo != "" {
		repo = cfg.UpdateRepo
	}
	st := update.New(repo, buildinfo.Version, true).Check()
	if st.Err != "" {
		return fmt.Errorf("update check failed: %s", st.Err)
	}
	fmt.Printf("installed: %s\nlatest:    %s (%s)\n", st.Current, st.Latest.Tag, st.Latest.Published.Format("2006-01-02"))
	if st.Available {
		fmt.Printf("\nUpdate available: %s\n  %s\n  sudo /opt/iridium/update.sh %s\n", st.Latest.Tag, st.Latest.URL, st.Latest.Tag)
	} else {
		fmt.Println("\nIridium is up to date.")
	}
	return nil
}
