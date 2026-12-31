package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/authsec-ai/open-agent-runtime/internal/collector"
	"github.com/authsec-ai/open-agent-runtime/internal/daemon"
	"github.com/authsec-ai/open-agent-runtime/internal/detect"
	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/link"
	"github.com/authsec-ai/open-agent-runtime/internal/siem"
)

const (
	unitDir     = "/etc/systemd/system"
	unitName    = "open-agent-runtime.service"
	unitPath    = unitDir + "/" + unitName
	installPath = "/usr/local/bin/open-agent-runtime"
)

func newDaemonCmd() *cobra.Command {
	var (
		logPath, policies, siemTokenEnv string
		noEBPF, noEnforce, noDetect     bool
		noConnect, linkTools            bool
		collectorState                  string
		quarantineThreats, siemInsecure bool
		poll, minRehearsal, learning    time.Duration
		siemSpecs                       []string
	)
	run := func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if logPath == "" {
			logPath = events.DefaultPath()
		}
		if policies == "" {
			policies = enforcementDir()
		}
		if policies == "none" {
			policies = ""
		} else if abs, err := filepath.Abs(policies); err == nil {
			policies = abs
		}
		host, _ := os.Hostname()
		te, err := tokenEnvFor(cmd.Flags().Changed("siem-token-env"), siemTokenEnv)
		if err != nil {
			return err
		}
		httpSinks := 0
		for _, spec := range siemSpecs {
			if strings.HasPrefix(spec, "webhook+") || strings.HasPrefix(spec, "splunk+") {
				httpSinks++
			}
		}
		if te != "" && httpSinks > 1 {
			return usageErr("one SIEM token would go to %d HTTP destinations: use one webhook or Splunk destination per daemon", httpSinks)
		}
		var sinks []daemon.Sink
		for i, spec := range siemSpecs {
			ste := ""
			if strings.HasPrefix(spec, "webhook+") || strings.HasPrefix(spec, "splunk+") {
				ste = te // the token goes only to the HTTP destination
			}
			sk, err := siem.Open(spec, siem.Options{Version: Version, Hostname: host, TokenEnv: ste, InsecureSkipVerify: siemInsecure})
			if err != nil {
				return usageErr("--siem #%d: %v", i+1, err)
			}
			defer sk.Close()
			sinks = append(sinks, sk)
		}
		if minRehearsal < 0 {
			return usageErr("--min-rehearsal must not be negative")
		}
		opts := daemon.Options{LogPath: logPath, PolicyDir: policies, NoEBPF: noEBPF, NoEnforce: noEnforce, Poll: poll,
			Status: cmd.ErrOrStderr(), Detect: !noDetect, QuarantineThreats: quarantineThreats, SIEM: sinks, MinRehearsal: minRehearsal,
			BaselineLearning: learning, LinkToolCalls: linkTools}
		if collectorState != "" {
			// A v2 collector (authsec-local): enrolled, synced through
			// /api/iga/v2/agent-sync, policies delivered signed.
			errOut := cmd.ErrOrStderr()
			col, err := collector.New(collector.Options{Version: Version, StateDir: collectorState,
				PolicyDir: filepath.Join(collectorState, "policies"), Status: func(s string) { fmt.Fprintln(errOut, s) }})
			if err != nil {
				return ioErr(fmt.Errorf("collector: %w (enroll with 'open-agent-runtime collector enroll')", err))
			}
			opts.Link, opts.ConsolePolicyDir = col, filepath.Join(collectorState, "policies")
			fmt.Fprintf(errOut, "collector %s: %s\n", col.State().CollectorID, col.State().URL)
		} else if !noConnect {
			lc, err := link.Load(link.Path())
			switch {
			case err == nil:
				errOut := cmd.ErrOrStderr()
				opts.ConsolePolicyDir = consolePolicyDir(logPath)
				opts.Link = link.New(lc, link.Options{Version: Version, ConsoleDir: opts.ConsolePolicyDir,
					LogPath: logPath, Status: func(s string) { fmt.Fprintln(errOut, s) }})
				fmt.Fprintf(errOut, "console: %s, workspace %s\n", lc.Base(), lc.WorkspaceID)
			case !errors.Is(err, os.ErrNotExist):
				return ioErr(fmt.Errorf("console connection: %w (fix it, run 'open-agent-runtime disconnect', or pass --no-connect)", err))
			}
		}
		err = daemon.Run(ctx, opts)
		if err != nil {
			return ioErr(err)
		}
		return nil
	}
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Follow agents in the background and log what they do",
		Long: `Runs the sensor in the foreground: it follows every running AI agent and logs
the programs it starts, the files it opens and where it connects (see
'open-agent-runtime access').

On Linux as root it uses eBPF (kernel 5.8+ with BTF). Otherwise it polls the
process table and logs agents and their connections, but not files.`,
		Example: `  sudo open-agent-runtime daemon                 # foreground, Ctrl-C to stop
  sudo open-agent-runtime daemon install         # systemd service, starts at boot
  open-agent-runtime daemon status`,
		Args: cobra.NoArgs,
		RunE: run,
	}
	f := cmd.PersistentFlags()
	f.StringVar(&logPath, "log", "", "event log (default /var/lib/authsec/events.jsonl as root, else ~/.local/state/authsec/events.jsonl)")
	runCmd := &cobra.Command{Use: "run", Short: "Run in the foreground (what the service runs)", Args: cobra.NoArgs, RunE: run}
	for _, c := range []*cobra.Command{cmd, runCmd} {
		c.Flags().BoolVar(&noEBPF, "no-ebpf", false, "poll the process table instead of using eBPF")
		c.Flags().DurationVar(&poll, "poll", 5*time.Second, "poll interval without eBPF")
		c.Flags().StringVar(&policies, "policies", "", "policy folder to apply (default /etc/authsec/policies, else ./policies; \"none\" to only observe)")
		c.Flags().BoolVar(&noEnforce, "no-enforce", false, "log what policies would block, block nothing")
		c.Flags().BoolVar(&noDetect, "no-detect", false, "turn off threat detections (ARTEX, offensive tools, connection fan-out, possible agents, behaviour baseline)")
		c.Flags().DurationVar(&learning, "baseline-learning", detect.DefaultLearning, "how long an agent's behaviour is learnt before deviations are reported")
		c.Flags().BoolVar(&quarantineThreats, "quarantine-threats", false, "quarantine an agent on a high-severity detection")
		c.Flags().DurationVar(&minRehearsal, "min-rehearsal", DefaultMinRehearsal, "how long a policy's programs list must rehearse without a refusal before programs.mode: enforce refuses anything (0: at once)")
		c.Flags().StringArrayVar(&siemSpecs, "siem", nil, "forward records to a SIEM: syslog+udp|tcp|tls://host:port, webhook+https://..., splunk+https://host:8088 (repeatable)")
		c.Flags().StringVar(&siemTokenEnv, "siem-token-env", "AUTHSEC_SIEM_TOKEN", "environment variable holding the SIEM token (the name, never the value)")
		c.Flags().BoolVar(&siemInsecure, "siem-insecure", false, "do not verify the SIEM's TLS certificate (testing only)")
		c.Flags().BoolVar(&linkTools, "link-tool-calls", false, "read the names of the tools a model asks for from agents' OpenSSL (never prompts or arguments) and link them to what the agents do (Linux, eBPF)")
		c.Flags().BoolVar(&noConnect, "no-connect", false, "do not use the console connection saved by 'open-agent-runtime connect'")
		c.Flags().StringVar(&collectorState, "collector-state", "", "run as the enrolled v2 collector kept in this folder (see 'open-agent-runtime collector')")
	}

	cmd.AddCommand(runCmd,
		newDaemonInstallCmd(&logPath),
		&cobra.Command{Use: "uninstall", Short: "Stop and remove the systemd service (root); the log is kept", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error { return uninstallService(cmd.OutOrStdout()) }},
		&cobra.Command{Use: "status", Short: "Show whether the service runs and what it logged", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error { return serviceStatus(cmd.OutOrStdout(), logPath) }},
	)
	return cmd
}

// unit is the systemd service. CPU and memory are capped: the sensor must
// never be the thing slowing a machine down.
func newDaemonInstallCmd(logPath *string) *cobra.Command {
	var (
		siemSpecs                   []string
		tokenEnv                    string
		quarantineThreats, noDetect bool
		linkTools                   bool
		minRehearsal, learning      time.Duration
	)
	c := &cobra.Command{
		Use:   "install",
		Short: "Install and start the systemd service (root)",
		Long: `Installs a systemd service, open-agent-runtime.service, that runs the daemon
with the policies in /etc/authsec/policies. A SIEM token goes in /etc/authsec/siem.env (root, mode 0600) as
NAME=value, with NAME given by --siem-token-env; it is never written into the
unit.

A service installed before v0.2.0, as ` + oldUnitName + `, is replaced: it
is stopped, and its options are kept unless you give options here.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var extra []string
			for _, spec := range siemSpecs {
				if !(strings.HasPrefix(spec, "syslog+") || strings.HasPrefix(spec, "webhook+") || strings.HasPrefix(spec, "splunk+")) {
					return usageErr("--siem: use syslog+udp|tcp|tls://, webhook+https:// or splunk+https://")
				}
				extra = append(extra, "--siem", spec)
			}
			if tokenEnv != "" {
				extra = append(extra, "--siem-token-env", tokenEnv)
			}
			if quarantineThreats {
				extra = append(extra, "--quarantine-threats")
			}
			if noDetect {
				extra = append(extra, "--no-detect")
			}
			if linkTools {
				extra = append(extra, "--link-tool-calls")
			}
			if minRehearsal != DefaultMinRehearsal {
				if minRehearsal < 0 {
					return usageErr("--min-rehearsal must not be negative")
				}
				extra = append(extra, "--min-rehearsal", minRehearsal.String())
			}
			if learning != detect.DefaultLearning {
				extra = append(extra, "--baseline-learning", learning.String())
			}
			return installService(cmd.OutOrStdout(), *logPath, extra)
		},
	}
	c.Flags().StringArrayVar(&siemSpecs, "siem", nil, "forward records to a SIEM (repeatable; see 'daemon --help')")
	c.Flags().StringVar(&tokenEnv, "siem-token-env", "", "name of the token variable set in /etc/authsec/siem.env")
	c.Flags().BoolVar(&quarantineThreats, "quarantine-threats", false, "quarantine an agent on a high-severity detection")
	c.Flags().BoolVar(&noDetect, "no-detect", false, "turn off threat detections")
	c.Flags().BoolVar(&linkTools, "link-tool-calls", false, "link the tools a model asks for to what agents do (see 'daemon --help')")
	c.Flags().DurationVar(&learning, "baseline-learning", detect.DefaultLearning, "how long an agent's behaviour is learnt before deviations are reported")
	c.Flags().DurationVar(&minRehearsal, "min-rehearsal", DefaultMinRehearsal, "how long a programs list must rehearse without a refusal before it is enforced")
	return c
}

// DefaultMinRehearsal is how long a programs list rehearses, unchanged and
// without a refusal, before programs.mode: enforce refuses anything.
const DefaultMinRehearsal = 24 * time.Hour

// systemdQuote quotes one ExecStart argument.
func systemdQuote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"'\\$%;") {
		return a
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$", "%", "%%")
	return `"` + r.Replace(a) + `"`
}

// systemdArgs is the end of an ExecStart line: each argument quoted, after a
// space.
func systemdArgs(args []string) string {
	var b strings.Builder
	for _, a := range args {
		b.WriteString(" " + systemdQuote(a))
	}
	return b.String()
}

// unit is the service file. tail ends its command line (systemdArgs).
func unit(bin, logPath, tail string) string {
	return fmt.Sprintf(`[Unit]
Description=Open Agent Runtime (finds AI agents, logs what they do, enforces their policies)
Documentation=https://authsec.ai
After=network-online.target

[Service]
ExecStart=%s daemon run --log %s --policies /etc/authsec/policies%s
EnvironmentFile=-/etc/authsec/siem.env
Restart=on-failure
RestartSec=5
Nice=10
MemoryMax=128M
CPUQuota=20%%
RuntimeDirectory=authsec
ProtectHome=read-only
ProtectSystem=full
# The folders the daemon writes: its log and state, and the connection
# folder (the console's actuation credential). '-' keeps a missing one from
# stopping the service (status 226/NAMESPACE); install creates them.
ReadWritePaths=-%s -%s /sys/fs/cgroup /run/authsec

[Install]
WantedBy=multi-user.target
`, bin, logPath, tail, path.Dir(filepath.ToSlash(logPath)), connDir)
}

// connDir is the root connection folder (link.Dir as root).
const connDir = "/etc/authsec"

func installService(w io.Writer, logPath string, extra []string) error {
	if runtime.GOOS != "linux" {
		return usageErr("daemon install supports systemd (Linux) for now; run 'open-agent-runtime daemon' under your service manager")
	}
	if os.Geteuid() != 0 {
		return usageErr("daemon install needs root: sudo open-agent-runtime daemon install")
	}
	tail := systemdArgs(extra)
	old, err := findOldService(unitDir)
	if err != nil {
		return ioErr(err)
	}
	if old != nil && len(extra) == 0 {
		tail = old.tail
		if logPath == "" {
			logPath = old.logPath
		}
	}
	if logPath == "" {
		logPath = "/var/lib/authsec/events.jsonl"
	}
	self, err := os.Executable()
	if err != nil {
		return ioErr(err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return ioErr(err)
	}
	if self != installPath {
		if err := copyFile(self, installPath, 0o755); err != nil {
			return ioErr(fmt.Errorf("copy binary to %s: %w", installPath, err))
		}
		fmt.Fprintf(w, "installed %s\n", installPath)
	}
	if err := linkOldCommand(oldInstallPath, installPath); err != nil {
		return ioErr(err)
	}
	// The unit makes these writable; systemd refuses to start a service whose
	// ReadWritePaths are missing, so they exist before it starts.
	// The hooks, run as the agent's user, read the policies: a strict umask
	// must not hide them.
	for _, d := range []string{filepath.Dir(logPath), connDir, SystemPolicyDir} {
		if err := enforce.MkdirReadable(d); err != nil {
			return ioErr(fmt.Errorf("create %s: %w", d, err))
		}
	}
	if err := os.WriteFile(unitPath, []byte(unit(installPath, logPath, tail)), 0o644); err != nil {
		return ioErr(err)
	}
	fmt.Fprintf(w, "wrote %s\n", unitPath)
	if old != nil {
		err = old.replace(w, connDir, systemctl)
	} else {
		err = startService(systemctl)
	}
	if err != nil {
		return ioErr(err)
	}
	fmt.Fprintf(w, "started %s; events go to %s\nCheck it with: open-agent-runtime daemon status\n", unitName, logPath)
	return nil
}

// startService starts the installed unit. A service that already runs is
// restarted: 'enable --now' would leave it running with its old options.
func startService(systemctl func(...string) error) error {
	for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	return nil
}

func systemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func uninstallService(w io.Writer) error {
	if os.Geteuid() != 0 {
		return usageErr("daemon uninstall needs root")
	}
	for _, name := range []string{unitName, oldUnitName} {
		path := filepath.Join(unitDir, name)
		if _, err := os.Lstat(path); name == oldUnitName && errors.Is(err, os.ErrNotExist) {
			continue
		}
		_ = systemctl("disable", "--now", name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ioErr(err)
		}
		fmt.Fprintf(w, "removed %s (the event log is kept)\n", name)
	}
	_ = systemctl("daemon-reload")
	return nil
}

func serviceStatus(w io.Writer, logPath string) error {
	name, state, hint := unitName, "not installed", ""
	if _, err := os.Stat(unitPath); err != nil {
		if old, _ := findOldService(unitDir); old != nil {
			name, hint = oldUnitName, "; the name before v0.2.0, switch with: sudo open-agent-runtime daemon install"
		}
	}
	if _, err := os.Stat(filepath.Join(unitDir, name)); err == nil {
		out, _ := exec.Command("systemctl", "is-active", name).Output()
		state = strings.TrimSpace(string(out))
	}
	fmt.Fprintf(w, "service:   %s (%s%s)\n", name, state, hint)
	if logPath == "" {
		logPath = events.ReadablePath()
	}
	recs, err := events.Read(logPath, time.Now().Add(-24*time.Hour))
	if err != nil {
		fmt.Fprintf(w, "event log: %v\n", err)
		return nil
	}
	count := map[string]int{}
	var mode, last string
	for _, r := range recs {
		count[r.Type]++
		if r.Type == events.Sensor && (strings.HasPrefix(r.Note, "started") || r.Note == "stopped") {
			mode = r.Note // "started (ebpf)", "started (polling)" or "stopped"
		}
		last = r.Time.Local().Format("2006-01-02 15:04:05")
	}
	fmt.Fprintf(w, "event log: %s\nsensor:    %s\nlast 24h:  %d agents started, %d programs, %d files, %d connections (last event %s)\n",
		logPath, mode, count[events.AgentStarted], count[events.Process], count[events.File], count[events.Network], last)
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	// The umask must not take the mode away: the hooks run the copied binary.
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
