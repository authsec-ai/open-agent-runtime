package enforce

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/authsec-ai/open-agent-runtime/internal/policy"
)

// Tool-call hooks of agents other than Claude Code. Each sends one JSON
// object on stdin before a tool runs and reads the answer on stdout; the
// formats are in docs/notes/enforcement-formats.md. A call is translated to
// the same tools as Claude Code's, so one set of rules decides all of them.

// HookAgent is an agent whose tool calls can be decided.
type HookAgent struct {
	ID   string
	Name string
	// Policies are the agent ids whose policy applies: every one that exists.
	Policies []string
}

// HookAgents are the agents 'enforce tools' covers.
var HookAgents = []HookAgent{
	{ID: "codex", Name: "Codex", Policies: []string{"codex"}},
	{ID: "gemini-cli", Name: "Gemini CLI", Policies: []string{"gemini-cli"}},
	{ID: "copilot", Name: "GitHub Copilot", Policies: []string{"copilot"}},
	// The editor and its command line share one hook file.
	{ID: "cursor", Name: "Cursor", Policies: []string{"cursor", "cursor-agent"}},
}

// HookAgentByID finds one of HookAgents.
func HookAgentByID(id string) (HookAgent, bool) {
	for _, a := range HookAgents {
		if a.ID == id {
			return a, true
		}
	}
	return HookAgent{}, false
}

// ToolCall is one call as an agent's hook describes it.
type ToolCall struct {
	Agent   string
	Event   string
	Tool    string // the agent's own name for it
	Session string
	Cwd     string
	// Skip: another event of the same agent reports this call, with more in it.
	Skip bool

	parts []callPart
}

// callPart is one thing a call does; a patch can write many files.
type callPart struct {
	in HookInput // in Claude Code's terms
	// mcp is the MCP server's own name, when the agent gives it.
	mcp    string
	hasMCP bool
	// maybe are the names the server can have, when the agent's name for the
	// tool does not say where the server's ends.
	maybe []string
	// unknown says what could not be read from the call: it is refused if the
	// policy has rules of that kind.
	unknown string
}

type rawCall struct {
	SessionID      string          `json:"session_id"`
	ConversationID string          `json:"conversation_id"`
	Event          string          `json:"hook_event_name"`
	Cwd            string          `json:"cwd"`
	Roots          []string        `json:"workspace_roots"`
	Tool           string          `json:"tool_name"`
	Input          json.RawMessage `json:"tool_input"`
	Command        string          `json:"command"`   // Cursor beforeShellExecution
	FilePath       string          `json:"file_path"` // Cursor beforeReadFile
	Server         string          `json:"mcp_server_name"`
	HookName       string          `json:"hookName"` // Copilot permissionRequest, with the next two
	ToolName       string          `json:"toolName"`
	SessionName    string          `json:"sessionId"`
	MCP            *struct {
		Server string `json:"server_name"`
	} `json:"mcp_context"` // Gemini CLI
}

// ReadToolCall reads the hook input of one of HookAgents.
func ReadToolCall(agent string, raw []byte) (*ToolCall, error) {
	var r rawCall
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	c := &ToolCall{Agent: agent, Event: r.Event, Tool: r.Tool, Session: r.SessionID, Cwd: r.Cwd}
	if c.Session == "" {
		c.Session = r.ConversationID
	}
	if c.Cwd == "" && len(r.Roots) > 0 {
		c.Cwd = r.Roots[0]
	}
	args, text := toolInput(r.Input)
	switch agent {
	case "codex":
		c.codex(args)
	case "gemini-cli":
		server := ""
		if r.MCP != nil {
			server = r.MCP.Server
		}
		c.gemini(args, server, r.MCP != nil)
	case "copilot":
		if r.HookName == "permissionRequest" {
			// The only event that names the server; others are decided already.
			c.Event, c.Tool, c.Session = r.HookName, r.ToolName, r.SessionName
			c.Skip = true
			if server, _, ok := strings.Cut(r.ToolName, "/"); ok {
				c.server(server, true)
			}
			break
		}
		c.copilot(args, text)
	case "cursor":
		c.cursor(r, args)
	default:
		return nil, fmt.Errorf("no hook for agent %q", agent)
	}
	if c.Tool == "" && !c.Skip {
		return nil, errors.New("the call names no tool")
	}
	return c, nil
}

// toolInput is a call's arguments: an object, an object written as a string,
// or plain text (a patch).
func toolInput(raw json.RawMessage) (map[string]any, string) {
	var args map[string]any
	if json.Unmarshal(raw, &args) == nil {
		return args, ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil && json.Unmarshal([]byte(text), &args) == nil {
		return args, text
	}
	return nil, text
}

func (c *ToolCall) add(tool string, input map[string]any) {
	c.parts = append(c.parts, callPart{in: HookInput{Cwd: c.Cwd, ToolName: tool, ToolInput: input}})
}

func (c *ToolCall) unknown(kind string) { c.parts = append(c.parts, callPart{unknown: kind}) }

func (c *ToolCall) server(name string, known bool) {
	if !known || name == "" {
		c.unknown("mcp")
		return
	}
	c.parts = append(c.parts, callPart{mcp: name, hasMCP: true})
}

func (c *ToolCall) shell(cmd string) {
	if cmd == "" {
		c.unknown("command")
		return
	}
	c.add("Bash", map[string]any{"command": cmd})
}

func (c *ToolCall) file(tool, path string) {
	if path == "" {
		c.unknown("file")
		return
	}
	c.add(tool, map[string]any{"file_path": path})
}

// pathKeys are the names agents give the argument with a tool's file.
var pathKeys = []string{"file_path", "path", "target_file", "notebook_path", "target_notebook", "filePath"}

func text(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, _ := args[k].(string); s != "" {
			return s
		}
	}
	return ""
}

// texts are the values of arguments that may be one string or a list.
func texts(args map[string]any, keys ...string) []string {
	var out []string
	for _, k := range keys {
		switch v := args[k].(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func (c *ToolCall) codex(args map[string]any) {
	cmd := text(args, "command")
	switch {
	case c.Tool == "Bash":
		c.shell(cmd)
		// Codex applies a patch given to the shell itself: no program writes
		// the files, so the command's name says nothing about them.
		if strings.Contains(cmd, patchBegin) {
			dir := c.Cwd
			if m := cdFirst.FindStringSubmatch(cmd); m != nil {
				d := strings.Trim(m[1], `'"`)
				if !filepath.IsAbs(d) && !strings.HasPrefix(d, "~") {
					d = filepath.Join(dir, d)
				}
				dir = d
			}
			c.patch(cmd, dir)
		}
	case c.Tool == "apply_patch":
		c.patch(cmd, c.Cwd)
	case strings.HasPrefix(c.Tool, "mcp__"):
		// Codex writes "_" for "-" in a server's name.
		c.parts = append(c.parts, callPart{maybe: prefixes(strings.TrimPrefix(c.Tool, "mcp__"), "__")})
	case c.Tool == "read_mcp_resource" || c.Tool == "list_mcp_resources" || c.Tool == "list_mcp_resource_templates":
		if s := text(args, "server"); s != "" || c.Tool == "read_mcp_resource" {
			c.server(s, true)
		}
	case c.Tool == "view_image":
		c.file("Read", text(args, pathKeys...))
	}
}

// prefixes are the possible first parts of a name joined by sep, shortest first.
func prefixes(name, sep string) []string {
	var out []string
	for i := strings.Index(name, sep); i >= 0; {
		out = append(out, name[:i])
		j := strings.Index(name[i+len(sep):], sep)
		if j < 0 {
			break
		}
		i += len(sep) + j
	}
	return out
}

const patchBegin = "*** Begin Patch"

var (
	cdFirst   = regexp.MustCompile(`^\s*cd\s+('[^']*'|"[^"]*"|[^\s;&|]+)\s*&&`)
	patchFile = regexp.MustCompile(`(?m)^\s*\*\*\* (?:Add File|Delete File|Update File|Move to): *(.+?)\s*$`)
)

// patch adds the files a patch writes.
func (c *ToolCall) patch(patch, dir string) {
	found := patchFile.FindAllStringSubmatch(patch, -1)
	if len(found) == 0 {
		c.unknown("file")
	}
	for _, m := range found {
		p := m[1]
		if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~") {
			p = dir + "/" + p
		}
		c.file("Edit", p)
	}
}

var webURL = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s<>"'` + "`" + `]+`)

func (c *ToolCall) web(from string) {
	found := webURL.FindAllString(from, -1)
	if len(found) == 0 {
		c.unknown("web")
	}
	for _, u := range found {
		c.add("WebFetch", map[string]any{"url": strings.TrimRight(u, ".,;:!?)]}")})
	}
}

func (c *ToolCall) gemini(args map[string]any, server string, mcp bool) {
	switch {
	case mcp || strings.HasPrefix(c.Tool, "mcp_"):
		c.server(server, mcp)
		return
	case c.Tool == "read_mcp_resource":
		c.unknown("mcp")
		return
	}
	switch c.Tool {
	case "run_shell_command":
		c.shell(text(args, "command"))
	case "read_file":
		c.file("Read", text(args, pathKeys...))
	case "write_file", "replace":
		c.file("Write", text(args, pathKeys...))
	case "read_many_files":
		list, _ := args["include"].([]any)
		if len(list) == 0 {
			c.unknown("file")
		}
		for _, x := range list {
			s, _ := x.(string)
			c.file("Read", globRoot(s))
		}
	case "glob", "grep_search", "search_file_content", "list_directory":
		if p := text(args, "dir_path", "path"); p != "" {
			c.file("Read", p)
		}
		if p := text(args, "pattern"); c.Tool == "glob" && (filepath.IsAbs(p) || strings.HasPrefix(p, "..")) {
			c.file("Read", globRoot(p))
		}
	case "web_fetch":
		c.web(text(args, "prompt") + " " + text(args, "url"))
	}
}

// globRoot is the folder a pattern looks in, or the file it names.
func globRoot(p string) string {
	i := strings.IndexAny(p, "*?[{")
	if i < 0 {
		return p
	}
	if j := strings.LastIndex(p[:i], "/"); j > 0 {
		return p[:j]
	} else if j == 0 {
		return "/"
	}
	return "."
}

func (c *ToolCall) copilot(args map[string]any, body string) {
	switch c.Tool {
	case "Bash", "bash", "powershell":
		c.shell(text(args, "command"))
	case "Read", "view":
		c.file("Read", text(args, pathKeys...))
	case "Write", "create", "Edit", "edit", "str_replace_editor", "apply_patch":
		if p := text(args, pathKeys...); p != "" {
			c.file("Edit", p)
			return
		}
		if body == "" {
			body = text(args, "patch", "input", "command")
		}
		c.patch(body, c.Cwd)
	case "WebFetch", "web_fetch":
		c.web(text(args, "url"))
	case "Grep", "Glob", "grep", "rg", "glob":
		for _, p := range texts(args, "path", "paths") {
			c.file("Read", globRoot(p))
		}
		if p := text(args, "pattern"); strings.EqualFold(c.Tool, "glob") && (filepath.IsAbs(p) || strings.HasPrefix(p, "..")) {
			c.file("Read", globRoot(p))
		}
	default: // SERVER-TOOL; its own tools have no "-" in their names
		if names := prefixes(c.Tool, "-"); len(names) > 0 {
			c.parts = append(c.parts, callPart{maybe: names})
		}
	}
}

func (c *ToolCall) cursor(r rawCall, args map[string]any) {
	switch r.Event {
	case "beforeShellExecution":
		c.Tool = "Shell"
		c.shell(r.Command)
		return
	case "beforeMCPExecution":
		c.server(r.Server, true)
		return
	case "beforeReadFile":
		c.Tool = "Read"
		c.file("Read", r.FilePath)
		return
	}
	switch {
	case c.Tool == "Shell" || c.Tool == "Read" || strings.HasPrefix(c.Tool, "MCP:"):
		c.Skip = true
	case c.Tool == "Write" || c.Tool == "Delete" || c.Tool == "Edit":
		c.file("Write", text(args, pathKeys...))
	case c.Tool == "Grep":
		if p := text(args, "path"); p != "" {
			c.file("Read", p)
		}
	case c.Tool == "WebFetch":
		c.web(text(args, "url"))
	}
}

// Decide applies a policy to a call: refused if any part is, else a person
// is asked if any part needs it.
func (c *ToolCall) Decide(p *policy.Policy, home string) HookDecision {
	out := HookDecision{Decision: policy.Decision{Action: policy.Allow, Rule: "no rule for this tool"}, What: c.Tool}
	for i, part := range c.parts {
		if d := part.decide(p, home, c.Tool); i == 0 || Stricter(d, out) {
			out = d
		}
	}
	return out
}

// Stricter: a refuses what b lets through, or asks about it.
func Stricter(a, b HookDecision) bool {
	rank := map[string]int{policy.Allow: 0, policy.Ask: 1, policy.Deny: 2}
	return rank[a.Action] > rank[b.Action]
}

func (c callPart) decide(p *policy.Policy, home, tool string) HookDecision {
	switch {
	case c.unknown != "":
		d := HookDecision{Decision: policy.Decision{Action: policy.Allow, Rule: "no rule for this tool"}, Kind: c.unknown, What: tool}
		if hasRules(p, c.unknown) {
			d.Action, d.Rule = policy.Deny, c.unknown+" (what this call would use cannot be read from it)"
		}
		return d
	case c.hasMCP:
		return HookDecision{Decision: p.DecideMCP(c.mcp), Kind: "mcp", What: c.mcp + " " + tool}
	}
	if c.maybe != nil {
		return HookDecision{Decision: decideMaybeMCP(p, c.maybe), Kind: "mcp", What: tool}
	}
	d := DecideClaudeTool(p, c.in, home)
	// "~" may or may not mean the home folder to the agent: both must do.
	if f, _ := c.in.ToolInput["file_path"].(string); home != "" && (f == "~" || strings.HasPrefix(f, "~/")) {
		in := c.in
		in.ToolInput = map[string]any{"file_path": filepath.Join(home, strings.TrimPrefix(f, "~"))}
		if at := DecideClaudeTool(p, in, home); Stricter(at, d) || d.Action == at.Action {
			d = at
		}
	}
	return d
}

// decideMaybeMCP decides a server known only by the names it can have: refused
// if a rule refuses any of them, allowed if one allows any. "-" and "_" are the
// same here.
func decideMaybeMCP(p *policy.Policy, names []string) policy.Decision {
	match := func(list []string) int {
		for i, pat := range list {
			for _, n := range names {
				if policy.GlobMatch(sameDash.Replace(pat), sameDash.Replace(n)) {
					return i
				}
			}
		}
		return -1
	}
	if i := match(p.MCPServers.Deny); i >= 0 {
		return policy.Decision{Action: policy.Deny, Rule: fmt.Sprintf("mcp_servers.deny[%d]", i)}
	}
	if i := match(p.MCPServers.Allow); i >= 0 {
		return policy.Decision{Action: policy.Allow, Rule: fmt.Sprintf("mcp_servers.allow[%d]", i)}
	}
	d := p.MCPServers.Default
	if d == "" {
		d = policy.Allow
	}
	return policy.Decision{Action: d, Rule: "mcp_servers.default"}
}

var sameDash = strings.NewReplacer("-", "_", ".", "_", " ", "_")

func hasRules(p *policy.Policy, kind string) bool {
	switch kind {
	case "command":
		c := p.Commands
		return len(c.Deny)+len(c.Ask)+len(c.Allow) > 0 || c.Default == policy.Deny
	case "file":
		f := p.Filesystem
		return p.Confined() || len(f.Deny)+len(f.ReadOnly)+len(f.ReadWrite) > 0
	case "mcp":
		m := p.MCPServers
		return len(m.Deny)+len(m.Allow) > 0 || m.Default == policy.Deny
	case "web":
		return len(p.Network.Deny)+len(p.Network.Allow) > 0 || p.Network.Default == policy.Deny
	}
	return true
}

// CanAsk: the agent lets this hook have a person decide.
func (c *ToolCall) CanAsk() bool {
	switch c.Agent {
	case "gemini-cli", "copilot":
		return true
	case "cursor":
		return c.Event == "beforeShellExecution" || c.Event == "beforeMCPExecution"
	}
	return false // Codex runs the call when a hook answers "ask"
}

// Answer is the hook's stdout. enforced false lets the call through.
func (c *ToolCall) Answer(d HookDecision, enforced bool) []byte {
	if !enforced || d.Action == policy.Allow || (c.Event == "permissionRequest" && d.Action == policy.Ask) {
		if c.Agent == "cursor" { // it takes silence for a failed hook
			return []byte(`{"permission":"allow"}`)
		}
		return nil
	}
	action := d.Action
	reason := fmt.Sprintf("Open Agent Runtime policy (%s): %s %s", d.Rule, verb(d), clip(d.What, 200))
	if action == policy.Ask && !c.CanAsk() {
		action = policy.Deny
		reason += " (this agent's hooks cannot ask a person: run it yourself, or allow it in the policy)"
	}
	var out map[string]any
	switch c.Agent {
	case "gemini-cli":
		out = map[string]any{"decision": action, "reason": reason, "systemMessage": reason}
	case "copilot":
		if c.Event == "permissionRequest" {
			out = map[string]any{"behavior": "deny", "message": reason}
			break
		}
		out = map[string]any{"permissionDecision": action, "permissionDecisionReason": reason}
	case "cursor":
		out = map[string]any{"permission": action, "user_message": reason, "agent_message": reason}
	default:
		out = map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PreToolUse",
			"permissionDecision": action, "permissionDecisionReason": reason}}
	}
	b, _ := json.Marshal(out)
	return b
}
