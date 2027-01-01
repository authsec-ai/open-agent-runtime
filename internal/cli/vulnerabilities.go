package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/authsec-ai/open-agent-runtime/internal/finding"
	"github.com/authsec-ai/open-agent-runtime/internal/proc"
	"github.com/authsec-ai/open-agent-runtime/internal/recognise"
	"github.com/authsec-ai/open-agent-runtime/internal/report"
	"github.com/authsec-ai/open-agent-runtime/internal/scan"
	"github.com/authsec-ai/open-agent-runtime/internal/vuln"
)

// vulnerabilitiesSchema names the JSON format of `vulnerabilities`.
const vulnerabilitiesSchema = "open-agent-runtime.vulnerabilities/v1"

type vulnerabilitiesReport struct {
	Schema     string           `json:"schema"`
	TakenAt    time.Time        `json:"taken_at"`
	Machine    report.Machine   `json:"machine"`
	Database   string           `json:"database,omitempty"` // "" when nothing was looked up
	Partial    bool             `json:"partial"`            // other users' processes were not fully readable
	Components []vuln.Component `json:"components"`
}

func newVulnerabilitiesCmd() *cobra.Command {
	var (
		online, asJSON bool
		api, failOn    string
		projects       []string
	)
	cmd := &cobra.Command{
		Use:     "vulnerabilities",
		Aliases: []string{"vulns"},
		Short:   "List agents and MCP servers with known vulnerabilities",
		Long: `Finds the version of every AI agent and MCP server on this machine and, with
--online, looks each up in OSV (osv.dev), a public database of known
vulnerabilities. It only reports: nothing is changed or blocked.

Without --online nothing is sent and only the versions are listed. --online
sends the package names and versions shown, and nothing else. If a name is
itself private, point --api at your own copy of the service.`,
		Example: `  open-agent-runtime vulnerabilities
  open-agent-runtime vulnerabilities --online
  open-agent-runtime vulnerabilities --online --fail-on high --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if failOn != "" && vuln.Rank(failOn) == 0 {
				return usageErr("--fail-on: use low, medium, high or critical")
			}
			if !online && (failOn != "" || cmd.Flags().Changed("api")) {
				return usageErr("--fail-on and --api need --online")
			}
			client, err := vuln.NewClient(api)
			if err != nil {
				return usageErr("--api: %v", err)
			}
			snap, err := proc.Take()
			if err != nil {
				return ioErr(err)
			}
			s, err := scan.Run(scan.Options{Projects: projects, KnownProjects: true, Only: []finding.Kind{finding.MCPServer}, CLIVersion: Version})
			if err != nil {
				return ioErr(err)
			}
			r := &vulnerabilitiesReport{Schema: vulnerabilitiesSchema, TakenAt: snap.Taken.UTC().Truncate(time.Second),
				Machine: scan.ThisMachine(""), Partial: snap.Partial,
				Components: vuln.Components(vuln.Found{Running: recognise.Recognise(snap, recognise.Options{}), MCPServers: s.Findings,
					LookPath: func(name string) string { p, _ := exec.LookPath(name); return p }})}
			return runVulnerabilities(cmd.Context(), cmd.OutOrStdout(), r, client, online, asJSON, api, failOn)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&online, "online", false, "look the versions up in OSV (sends package names and versions)")
	f.StringVar(&api, "api", vuln.DefaultAPI, "address of the OSV service")
	f.StringVar(&failOn, "fail-on", "", "exit with 1 when one is this severe or worse: low, medium, high, critical")
	f.StringArrayVar(&projects, "project", nil, "also read this project's MCP servers (repeatable)")
	f.BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// runVulnerabilities looks r's components up, prints r and returns the exit code.
func runVulnerabilities(ctx context.Context, w io.Writer, r *vulnerabilitiesReport, client *vuln.Client, online, asJSON bool, api, failOn string) error {
	failed, hit := 0, false
	if r.Components == nil {
		r.Components = []vuln.Component{}
	}
	if online {
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		r.Database = api
		failed = client.Check(ctx, r.Components)
		for _, c := range r.Components {
			for _, v := range c.Vulnerabilities {
				// One without a severity counts: nobody said it is harmless.
				hit = hit || failOn != "" && (v.Severity == vuln.Unknown || vuln.Rank(v.Severity) >= vuln.Rank(failOn))
			}
		}
	}
	var err error
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(r)
	} else {
		home, _ := os.UserHomeDir()
		err = vulnerabilitiesTable(w, r, home)
	}
	switch {
	case err != nil:
		return ioErr(err)
	case hit && failed > 0:
		return &ExitError{Code: ExitSignal, Err: fmt.Errorf("found a known vulnerability of severity %s or worse, and %d could not be looked up", failOn, failed)}
	case hit:
		return &ExitError{Code: ExitSignal, Err: fmt.Errorf("found a known vulnerability of severity %s or worse", failOn)}
	case failed > 0:
		return &ExitError{Code: ExitRemote, Err: fmt.Errorf("%d could not be looked up, so the list is incomplete", failed)}
	}
	return nil
}

func vulnerabilitiesTable(w io.Writer, r *vulnerabilitiesReport, home string) error {
	b := &strings.Builder{}
	checked, bad, total, unknown, failed := 0, 0, 0, 0, 0
	for _, c := range r.Components {
		// Names and paths come from settings and processes, also of other users.
		where, names := make([]string, len(c.Where)), make([]string, len(c.Names))
		for i, p := range c.Where {
			where[i] = vuln.Printable(report.Tilde(p, home), 500)
		}
		for i, n := range c.Names {
			names[i] = vuln.Printable(n, 100)
		}
		head := strings.Join(names, ", ")
		switch {
		case c.Package == "":
			head += "  (package not known)"
		case c.Version == "":
			head += "  " + c.Package + "  (version not known)"
		default:
			head += "  " + c.Package + " " + c.Version
		}
		fmt.Fprintf(b, "%s\n    %s\n", head, strings.Join(where, "; "))
		if c.Version == "" {
			unknown++
		}
		if c.Checked {
			checked++
		}
		switch {
		case c.Error != "":
			failed++
			fmt.Fprintf(b, "    NOT CHECKED: %s\n", c.Error)
		case c.Checked && len(c.Vulnerabilities) == 0:
			b.WriteString("    no known vulnerabilities\n")
		case len(c.Vulnerabilities) > 0:
			bad++
			total += len(c.Vulnerabilities)
			unfixed := 0
			for _, v := range c.Vulnerabilities {
				fix := "no fixed version listed"
				if v.FixedIn == "" {
					unfixed++
				} else {
					fix = "fixed in " + v.FixedIn
				}
				fmt.Fprintf(b, "    %-8s  %s  %s  (%s)\n", strings.ToUpper(v.Severity), v.ID, v.Summary, fix)
			}
			if c.UpdateTo != "" {
				fmt.Fprintf(b, "    Update to %s", c.UpdateTo)
				if unfixed > 0 {
					fmt.Fprintf(b, "; %d of these have no fixed version listed", unfixed)
				}
				b.WriteString(".\n")
			}
		}
		b.WriteString("\n")
	}
	if len(r.Components) == 0 {
		b.WriteString("No AI agents or MCP servers found.\n")
	} else if r.Database == "" {
		fmt.Fprintf(b, "%d found. Nothing was looked up: add --online to check the versions in OSV, which sends these package names and versions.\n", len(r.Components))
	} else {
		fmt.Fprintf(b, "%d known vulnerabilities in %d of the %d checked", total, bad, checked)
		if unknown > 0 {
			fmt.Fprintf(b, "; %d could not be checked because the version is not known", unknown)
		}
		if failed > 0 {
			fmt.Fprintf(b, "; %d could not be looked up, so the list is incomplete", failed)
		}
		b.WriteString(".\n")
	}
	if r.Partial && os.Geteuid() != 0 {
		b.WriteString("Some processes of other users could not be read. Run with sudo to see every agent.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
