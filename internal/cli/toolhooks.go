package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/authsec-ai/open-agent-runtime/internal/control"
	"github.com/authsec-ai/open-agent-runtime/internal/enforce"
	"github.com/authsec-ai/open-agent-runtime/internal/events"
	"github.com/authsec-ai/open-agent-runtime/internal/parse"
	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// --- Codex, Gemini CLI, GitHub Copilot, Cursor ---

// hookFiles are the files of an agent; tests point it at files of their own.
var hookFiles = enforce.HookFiles

func newEnforceToolsCmd() *cobra.Command {
	var dir, bin string
	var all bool
	names := make([]string, 0, len(enforce.HookAgents))
	for _, a := range enforce.HookAgents {
		names = append(names, a.ID)
	}
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "Check the tool calls of Codex, Gemini CLI, Copilot and Cursor before they run",
		Long: `Adds a hook to the agents' machine-wide settings (root's files). Before a
tool runs, the hook applies the agent's policy to its shell command, files,
web address or MCP server, and logs the call. It blocks only when the policy's
mode is enforce. A call the hook cannot check is blocked.

Agents: ` + strings.Join(names, ", ") + ` (for Claude Code: 'enforce claude')`,
	}
	pick := func(args []string) ([]enforce.HookAgent, error) {
		if all && len(args) == 0 {
			return enforce.HookAgents, nil
		}
		if len(args) == 0 || all {
			return nil, usageErr("name the agents (%s), or use --all", strings.Join(names, ", "))
		}
		var out []enforce.HookAgent
		for _, id := range args {
			a, ok := enforce.HookAgentByID(id)
			if !ok {
				return nil, usageErr("unknown agent %q: use %s", id, strings.Join(names, ", "))
			}
			out = append(out, a)
		}
		return out, nil
	}
	// One agent's bad file does not stop the others: every error is returned
	// at the end. The rest of that agent's files are left, as they go together.
	each := func(args []string, f func(enforce.HookAgent, enforce.HookFile) error) error {
		agents, err := pick(args)
		if err != nil {
			return err
		}
		var errs []error
		for _, a := range agents {
			files := hookFiles(a.ID, runtime.GOOS)
			if len(files) == 0 {
				return usageErr("'enforce tools' supports Linux and macOS, not %s", runtime.GOOS)
			}
			for _, file := range files {
				if err := f(a, file); err != nil {
					errs = append(errs, err)
					break
				}
			}
		}
		if len(errs) > 0 {
			// Wrapped once more: Execute prints the outermost ExitError only.
			return ioErr(errors.Join(errs...))
		}
		return nil
	}
	install := &cobra.Command{Use: "install AGENT...", Short: "Add the hook (root)",
		RunE: func(cmd *cobra.Command, args []string) error {
			b, d, notes, err := toolHookPaths(bin, dir)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			var byHand []string
			err = each(args, func(a enforce.HookAgent, f enforce.HookFile) error {
				changed, err := f.Apply(enforce.ToolHookCommand(b, a.ID, d))
				switch {
				case errors.Is(err, enforce.ErrOwnFile):
					byHand = append(byHand, err.Error())
				case err != nil:
					return ioErr(fmt.Errorf("%s: %w (run with sudo?)", a.Name, err))
				case changed:
					fmt.Fprintf(out, "%s: wrote %s\n", a.Name, f.Path)
				default:
					fmt.Fprintf(out, "%s: %s is up to date\n", a.Name, f.Path)
				}
				return nil
			})
			for _, n := range append(notes, byHand...) {
				fmt.Fprintf(out, "note: %s\n", n)
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(out, "It applies to sessions started from now on.")
			return nil
		}}
	show := &cobra.Command{Use: "show AGENT...", Short: "Print the files without writing them",
		RunE: func(cmd *cobra.Command, args []string) error {
			b, d, _, err := toolHookPaths(bin, dir)
			if err != nil {
				return err
			}
			return each(args, func(a enforce.HookAgent, f enforce.HookFile) error {
				c, err := f.Content(enforce.ToolHookCommand(b, a.ID, d))
				if err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "note: %v\n", err)
					c = f.Fresh(enforce.ToolHookCommand(b, a.ID, d))
				}
				fmt.Fprintf(cmd.OutOrStdout(), "// %s: %s\n%s\n", a.Name, f.Path, c)
				return nil
			})
		}}
	uninstall := &cobra.Command{Use: "uninstall AGENT...", Short: "Remove the hook, keeping other settings (root)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return each(args, func(a enforce.HookAgent, f enforce.HookFile) error {
				changed, err := f.Apply("")
				if err != nil {
					return ioErr(fmt.Errorf("%s: %w (run with sudo?)", a.Name, err))
				}
				if changed {
					fmt.Fprintf(cmd.OutOrStdout(), "%s: removed from %s\n", a.Name, f.Path)
				}
				return nil
			})
		}}
	status := &cobra.Command{Use: "status", Short: "Show which agents have the hook", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			all = true
			return each(nil, func(a enforce.HookAgent, f enforce.HookFile) error {
				state := "not installed"
				if f.Installed() {
					state = "installed"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%-15s %-14s %s\n", a.Name, state, f.Path)
				return nil
			})
		}}
	for _, c := range []*cobra.Command{install, show, uninstall} {
		c.Flags().BoolVar(&all, "all", false, "every supported agent, installed on this machine or not")
	}
	for _, c := range []*cobra.Command{install, show} {
		c.Flags().StringVar(&dir, "dir", "", "policy folder the hook reads (default /etc/authsec/policies, else ./policies made absolute)")
		c.Flags().StringVar(&bin, "bin", "", "open-agent-runtime path the hook runs (default /usr/local/bin/open-agent-runtime if present, else this binary)")
	}
	cmd.AddCommand(install, show, uninstall, status)
	return cmd
}

// toolHookPaths are the program and policy folder a hook names, quoted for
// the shell, and what to say about them.
func toolHookPaths(bin, dir string) (string, string, []string, error) {
	if dir == "" {
		dir = enforcementDir()
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", nil, usageErr("%v", err)
	}
	if bin == "" {
		if _, err := os.Stat(installPath); err == nil {
			bin = installPath
		} else if self, err := os.Executable(); err == nil {
			bin = self
		}
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return "", "", nil, usageErr("%v", err)
	}
	var notes []string
	if abs != SystemPolicyDir {
		notes = append(notes, fmt.Sprintf("the hook reads %s; for a tamper-proof setup put policies in %s (root-owned)", abs, SystemPolicyDir))
	}
	if _, err := policy.LoadDir(abs); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", nil, fmt.Errorf("the policies in %s cannot be read: %w", abs, err)
	} else if err != nil {
		notes = append(notes, fmt.Sprintf("no policy folder at %s yet: calls are logged and allowed until there is one", abs))
	}
	return shellQuote(bin), shellQuote(abs), notes, nil
}

func newToolCallHookCmd() *cobra.Command {
	var agent, dir string
	cmd := &cobra.Command{Use: "tool-call", Short: "Decide one tool call of an agent from stdin", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Agents let a call through when a hook takes too long: refuse first.
			t := time.AfterFunc(hookDeadline, func() {
				fmt.Fprintln(cmd.ErrOrStderr(), "Open Agent Runtime: the check of this tool call took too long; blocked")
				os.Exit(2)
			})
			defer t.Stop()
			return runToolHook(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr(), agent, dir)
		}}
	cmd.Flags().StringVar(&agent, "agent", "", "the agent the call comes from")
	cmd.Flags().StringVar(&dir, "dir", "", "policy folder (default /etc/authsec/policies, else ./policies)")
	return cmd
}

const (
	hookDeadline  = 15 * time.Second
	maxHookInput  = 32 << 20 // a file being written is in it
	reportTimeout = 300 * time.Millisecond
)

// runToolHook decides one tool call and logs it. It refuses what it cannot
// read, and every call while the agent's policy has errors.
func runToolHook(in io.Reader, out, errOut io.Writer, agent, dir string) error {
	refuse := func(why string, err error) error {
		fmt.Fprintf(errOut, "Open Agent Runtime: %s; blocked\n", why)
		return &ExitError{Code: 2, Err: err}
	}
	ha, ok := enforce.HookAgentByID(agent)
	if !ok {
		return refuse("unknown agent", fmt.Errorf("no hook for agent %q", agent))
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxHookInput+1))
	if err == nil && len(raw) > maxHookInput {
		err = errors.New("it is too large")
	}
	var call *enforce.ToolCall
	if err == nil {
		call, err = enforce.ReadToolCall(agent, raw)
	}
	if err != nil {
		return refuse("unreadable tool call", err)
	}
	if dir == "" {
		dir = enforcementDir()
	}
	d := enforce.HookDecision{Decision: policy.Decision{Action: policy.Allow, Rule: "no policy"}, What: call.Tool}
	enforced := false
	files, err := policy.LoadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist): // no policy folder: nothing to enforce
	case err != nil:
		return refuse(unreadablePolicies(dir, err), err)
	default:
		set, first := policy.NewSet(files), true
		home, _ := os.UserHomeDir()
		for _, id := range ha.Policies {
			p, err := set.For(id)
			if err != nil {
				return refuse(fmt.Sprintf("the %s policy has errors (%v), and tool calls are refused until it is fixed", id, err), err)
			}
			if p == nil {
				continue
			}
			on := p.Mode == policy.Enforce
			// Of two policies, one that is enforced counts before one that is not.
			if x := call.Decide(p, home); first || (on && !enforced) || (on == enforced && enforce.Stricter(x, d)) {
				d, enforced, first = x, on, false
			}
		}
	}
	if !call.Skip || (enforced && d.Action == policy.Deny) {
		reportToolCall(&events.Agent{ID: ha.ID, Name: ha.Name, PID: os.Getppid()}, "agent-hook", call.Tool, call.Session, d, enforced)
	}
	if b := call.Answer(d, enforced); b != nil {
		if _, err := out.Write(append(b, '\n')); err != nil {
			return refuse("the answer could not be written", err)
		}
	}
	return nil
}

// unreadablePolicies is why a call is refused when there may be a policy.
func unreadablePolicies(dir string, err error) string {
	return fmt.Sprintf("the policies in %s cannot be read (%v); let every user read that folder and the ones above it, and tool calls are refused until then", dir, err)
}

// reportToolCall logs a tool call: a decision when it is not simply allowed.
// Best effort: the call is decided whether the daemon hears of it.
func reportToolCall(agent *events.Agent, source, tool, session string, d enforce.HookDecision, enforced bool) {
	rec := &events.Record{Type: events.ToolCall, Kind: d.Kind, Action: d.Action, Rule: d.Rule, Agent: agent,
		Source: source, Tool: tool, Session: session}
	what := d.What
	if d.Kind == "command" {
		what = parse.Command(what)
	}
	rec.Note = clipText(what, 300)
	if d.Action != policy.Allow {
		rec.Type, rec.Enforced = events.Decision, enforced
		rec.Note = tool + ": " + rec.Note
	}
	if d.Kind == "file" {
		rec.Path = d.What
	}
	_, _ = control.Call(controlSocket(), control.Request{Op: control.OpReport, Record: rec}, reportTimeout)
}
