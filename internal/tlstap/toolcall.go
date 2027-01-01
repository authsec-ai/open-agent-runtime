// Package tlstap reads the tool calls a model asks an agent to make, from the
// agent's own TLS library (uprobes on SSL_write and SSL_read), and links them
// to what the agent's processes do next.
//
// Only a tool's name, the call's id and the provider's format are kept.
// Message text, prompts, tool arguments, headers and keys are never stored,
// logged or sent: nothing outside this file and stream.go sees a buffer.
//
// The parsing and the linking are plain Go and run on every system; the
// kernel side (tracer_linux.go, bpf/tls.c) is Linux only.
package tlstap

import (
	"encoding/json"
	"strings"
)

// Provider formats.
const (
	Anthropic       = "anthropic"
	OpenAIChat      = "openai-chat"
	OpenAIResponses = "openai-responses"
)

// Call is all that is kept of one tool call in a model's reply.
type Call struct {
	Provider string
	Tool     string // sanitised, at most maxName bytes
	ID       string // "" when the reply's id does not look like one
}

const (
	maxName = 64
	maxID   = 100
	// maxCalls bounds the calls taken from one reply.
	maxCalls = 32
)

// The structs below name only the fields that are kept; encoding/json skips
// every other field.

// maxItems bounds each list of a reply. A list of empty items is a few bytes
// an item to send and a hundred to keep.
const maxItems = 128

// list is the first maxItems items of a JSON list. Anything but a list, such
// as content that is plain text, is an empty one.
type list[T any] []T

// UnmarshalJSON is given valid JSON, without space around it.
func (l *list[T]) UnmarshalJSON(b []byte) error {
	*l = nil
	if len(b) < 2 || b[0] != '[' {
		return nil
	}
	depth, start, quoted := 0, 1, false
	for i := 1; i < len(b); i++ {
		c := b[i]
		switch {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '[' || c == '{':
			depth++
		case depth > 0 && (c == ']' || c == '}'):
			depth--
		case depth == 0 && (c == ',' || c == ']'):
			var v T
			// An item of another shape is left empty.
			_ = json.Unmarshal(b[start:i], &v)
			if *l = append(*l, v); len(*l) == maxItems {
				return nil
			}
			start = i + 1
		}
	}
	return nil
}

type chatCall struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
	Custom struct {
		Name string `json:"name"`
	} `json:"custom"`
}

type block struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	CallID string `json:"call_id"`
	Name   string `json:"name"`
}

type choice struct {
	Index   int `json:"index"`
	Message struct {
		ToolCalls list[chatCall] `json:"tool_calls"`
	} `json:"message"`
	Delta struct {
		ToolCalls list[chatCall] `json:"tool_calls"`
	} `json:"delta"`
}

type reply struct {
	Type string `json:"type"`
	// Anthropic: a whole message, or a streamed block's start.
	Content      list[block] `json:"content"`
	ContentBlock block       `json:"content_block"`
	// OpenAI Chat Completions: whole or streamed.
	Choices list[choice] `json:"choices"`
	// OpenAI Responses: whole or streamed.
	Output list[block] `json:"output"`
	Item   block       `json:"item"`
}

// parser collects the calls of one reply.
type parser struct {
	n int
	// partial holds streamed Chat Completions calls until their name and id
	// have both arrived.
	partial map[[2]int]*Call
	done    map[[2]int]bool
}

// document reads one JSON document: a whole reply, or one stream event.
// Anything that is not one of the known shapes gives no calls.
func (p *parser) document(data []byte, emit func(Call)) {
	var r reply
	// A field of another type leaves the others decoded, so the error only
	// matters when the document is not JSON at all.
	if err := json.Unmarshal(data, &r); err != nil {
		if _, ok := err.(*json.UnmarshalTypeError); !ok {
			return
		}
	}
	switch r.Type {
	case "message":
		for _, b := range r.Content {
			if b.Type == "tool_use" {
				p.emit(Anthropic, b.Name, b.ID, emit)
			}
		}
	case "content_block_start":
		if r.ContentBlock.Type == "tool_use" {
			p.emit(Anthropic, r.ContentBlock.Name, r.ContentBlock.ID, emit)
		}
	case "response.output_item.added":
		p.item(r.Item, emit)
	}
	if strings.HasPrefix(r.Type, "response.") {
		return
	}
	for _, b := range r.Output {
		p.item(b, emit)
	}
	for _, c := range r.Choices {
		for _, tc := range c.Message.ToolCalls {
			p.emit(OpenAIChat, chatName(tc), tc.ID, emit)
		}
		for _, tc := range c.Delta.ToolCalls {
			p.delta([2]int{c.Index, tc.Index}, tc, emit)
		}
	}
}

func chatName(c chatCall) string {
	if c.Function.Name != "" {
		return c.Function.Name
	}
	return c.Custom.Name
}

func (p *parser) item(b block, emit func(Call)) {
	switch b.Type {
	case "function_call", "custom_tool_call":
		p.emit(OpenAIResponses, b.Name, b.CallID, emit)
	case "local_shell_call":
		p.emit(OpenAIResponses, "local_shell", b.CallID, emit)
	}
}

func (p *parser) delta(key [2]int, tc chatCall, emit func(Call)) {
	if p.done[key] || p.n >= maxCalls { // p.done has one entry a call
		return
	}
	c := p.partial[key]
	if c == nil {
		if len(p.partial) >= maxCalls {
			return
		}
		if p.partial == nil {
			p.partial, p.done = map[[2]int]*Call{}, map[[2]int]bool{}
		}
		c = &Call{}
		p.partial[key] = c
	}
	if c.ID == "" {
		c.ID = cleanID(tc.ID)
	}
	if c.Tool == "" {
		c.Tool = cleanName(chatName(tc))
	}
	if c.Tool != "" && c.ID != "" {
		p.finish(key, c, emit)
	}
}

// flush emits the streamed calls that never got an id.
func (p *parser) flush(emit func(Call)) {
	for key, c := range p.partial {
		if c.Tool != "" {
			p.finish(key, c, emit)
		}
	}
}

func (p *parser) finish(key [2]int, c *Call, emit func(Call)) {
	p.done[key] = true
	delete(p.partial, key)
	p.emit(OpenAIChat, c.Tool, c.ID, emit)
}

func (p *parser) emit(provider, name, id string, emit func(Call)) {
	name = cleanName(name)
	if name == "" || p.n >= maxCalls {
		return
	}
	p.n++
	emit(Call{Provider: provider, Tool: name, ID: cleanID(id)})
}

func nameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

// cleanName clips a tool name and replaces what does not belong in one.
func cleanName(s string) string {
	if len(s) > maxName {
		s = s[:maxName]
	}
	b := []byte(s)
	for i, c := range b {
		if !nameByte(c) && c != '.' && c != ':' && c != '/' {
			b[i] = '_'
		}
	}
	return string(b)
}

// cleanID returns s when it looks like a call id, else "". An id is not
// repaired: a changed id would match nothing.
func cleanID(s string) string {
	if len(s) > maxID {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !nameByte(s[i]) {
			return ""
		}
	}
	return strings.Clone(s)
}
