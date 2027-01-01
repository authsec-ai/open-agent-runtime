package tlstap

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strconv"
	"strings"
	"time"
)

// Event is what the tap tells the daemon.
type Event struct {
	Kind EventKind
	PID  int
	Time time.Time
	Call Call   // ToolCall
	Why  string // Unreadable: a fixed text, never data from the connection
}

// EventKind is the kind of an Event.
type EventKind int

const (
	// Request: the process sent a model request.
	Request EventKind = iota + 1
	// ToolCall: a reply asked for a tool call.
	ToolCall
	// Unreadable: a model connection whose tool calls cannot be read.
	Unreadable
)

// Bounds. A reply that passes one is given up, never kept longer.
const (
	maxConns      = 64 // each holds at most maxHeaders + maxLine apart from bodies
	maxHeaders    = 16 << 10
	maxLine       = 64 << 10  // one stream event; longer ones carry no call
	maxBody       = 512 << 10 // a reply read whole (not streamed)
	maxCompressed = 256 << 10
	maxInflated   = 1 << 20
	maxHeld       = 8 << 20 // all connections together
)

type connKey struct {
	pid int
	id  uint64 // the SSL object
}

type state int

const (
	inStatus state = iota
	inHeaders
	inBody
	chunkSize
	chunkData
	chunkEnd
	finished // nothing more is read until the next request
)

type conn struct {
	state     state
	held      []byte // an unfinished line of the headers or chunk framing
	line      []byte // an unfinished line of an event stream
	skip      bool   // the event-stream line is too long: drop up to its end
	body      []byte // a whole or compressed body
	remain    int    // bytes left of the chunk or of Content-Length (-1: to the end)
	headerLen int
	status    int
	chunked   bool
	sse       bool
	encoding  string
	used      time.Time
	calls     parser
}

// Tap follows the model requests and replies of TLS connections. It is not
// safe for concurrent use.
type Tap struct {
	out   func(Event)
	conns map[connKey]*conn
	held  int
}

// NewTap returns a tap telling out what it sees.
func NewTap(out func(Event)) *Tap {
	return &Tap{out: out, conns: map[connKey]*conn{}}
}

// Write takes the start of a write that begins a request. It reports whether
// the replies on this connection are wanted. head is zeroed.
func (t *Tap) Write(pid int, id uint64, head []byte, at time.Time) bool {
	defer clear(head)
	k := connKey{pid, id}
	if bytes.HasPrefix(head, []byte("PRI * HTTP/2")) {
		t.drop(k)
		t.out(Event{Kind: Unreadable, PID: pid, Time: at, Why: "HTTP/2"})
		return false
	}
	if !modelRequest(head) {
		t.drop(k)
		return false
	}
	t.drop(k)
	if len(t.conns) >= maxConns {
		t.evict()
	}
	t.conns[k] = &conn{used: at}
	t.out(Event{Kind: Request, PID: pid, Time: at})
	return true
}

// modelRequest: a POST to a path of a model API. The path is not kept.
func modelRequest(head []byte) bool {
	rest, ok := bytes.CutPrefix(head, []byte("POST "))
	if !ok {
		return false
	}
	if i := bytes.IndexAny(rest, " ?\r\n"); i >= 0 {
		rest = rest[:i]
	}
	for _, s := range []string{"/v1/messages", "/chat/completions", "/v1/responses", "/openai/responses", ":rawPredict", ":streamRawPredict"} {
		if bytes.HasSuffix(rest, []byte(s)) {
			return true
		}
	}
	return false
}

// Read takes what one read returned. lost says that some of it was not
// captured. data is zeroed.
func (t *Tap) Read(pid int, id uint64, data []byte, lost bool, at time.Time) {
	defer clear(data)
	c := t.conns[connKey{pid, id}]
	if c == nil || c.state == finished {
		return
	}
	c.used = at
	emit := func(call Call) { t.out(Event{Kind: ToolCall, PID: pid, Time: at, Call: call}) }
	why := ""
	if lost {
		why = "a read was larger than is captured"
	} else {
		why = t.feed(c, data, emit)
	}
	if why != "" {
		t.finish(c)
		t.out(Event{Kind: Unreadable, PID: pid, Time: at, Why: why})
	}
}

// Free forgets a connection.
func (t *Tap) Free(pid int, id uint64) { t.drop(connKey{pid, id}) }

// Forget forgets a process's connections.
func (t *Tap) Forget(pid int) {
	for k := range t.conns {
		if k.pid == pid {
			t.drop(k)
		}
	}
}

func (t *Tap) drop(k connKey) {
	if c := t.conns[k]; c != nil {
		t.finish(c)
		delete(t.conns, k)
	}
}

func (t *Tap) evict() {
	var old connKey
	var when time.Time
	for k, c := range t.conns {
		if when.IsZero() || c.used.Before(when) {
			old, when = k, c.used
		}
	}
	t.drop(old)
}

// finish releases a connection's buffers.
func (t *Tap) finish(c *conn) {
	t.held -= len(c.body)
	for _, b := range [][]byte{c.held, c.line, c.body} {
		clear(b[:cap(b)])
	}
	c.held, c.line, c.body, c.calls, c.state = nil, nil, nil, parser{}, finished
}

// feed runs one read through the HTTP/1.1 reply parser. It returns why the
// reply cannot be read ("": so far so good).
func (t *Tap) feed(c *conn, data []byte, emit func(Call)) string {
	for len(data) > 0 {
		switch c.state {
		case inStatus, inHeaders, chunkSize, chunkEnd:
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				if len(c.held)+len(data) > maxHeaders {
					return "a line of the reply is too long"
				}
				c.held = append(c.held, data...)
				return ""
			}
			if len(c.held)+i > maxHeaders {
				return "a line of the reply is too long"
			}
			c.held = append(c.held, data[:i]...)
			data = data[i+1:]
			line := strings.TrimSuffix(string(c.held), "\r")
			clear(c.held)
			c.held = c.held[:0]
			if why := t.framing(c, line, emit); why != "" {
				return why
			}
		case inBody, chunkData:
			n := len(data)
			if c.remain >= 0 && n > c.remain {
				n = c.remain
			}
			if why := t.content(c, data[:n], emit); why != "" {
				return why
			}
			data = data[n:]
			if c.remain < 0 {
				continue
			}
			if c.remain -= n; c.remain == 0 {
				if c.state == chunkData {
					c.state = chunkEnd
				} else {
					return t.end(c, emit)
				}
			}
		case finished:
			return ""
		}
	}
	return ""
}

// framing takes one line of the status, the headers or the chunk framing.
func (t *Tap) framing(c *conn, line string, emit func(Call)) string {
	switch c.state {
	case inStatus:
		proto, rest, _ := strings.Cut(line, " ")
		code, _, _ := strings.Cut(rest, " ")
		n, err := strconv.Atoi(code)
		if !strings.HasPrefix(proto, "HTTP/1.") || err != nil {
			return "the reply is not HTTP/1.1"
		}
		c.status, c.state, c.remain, c.headerLen = n, inHeaders, -1, 0
		c.chunked, c.sse, c.encoding = false, false, ""
	case inHeaders:
		if c.headerLen += len(line); c.headerLen > maxHeaders {
			return "the reply's headers are too long"
		}
		if line != "" {
			// Only the four headers that say how to read the body.
			name, value, _ := strings.Cut(line, ":")
			value = strings.ToLower(strings.TrimSpace(value))
			switch strings.ToLower(name) {
			case "content-type":
				c.sse = strings.HasPrefix(value, "text/event-stream")
			case "content-encoding":
				c.encoding = value
			case "transfer-encoding":
				c.chunked = strings.HasSuffix(value, "chunked")
			case "content-length":
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 {
					return "the reply has a bad length"
				}
				c.remain = n
			}
			return ""
		}
		switch {
		case c.status >= 100 && c.status < 200:
			c.state = inStatus
		case c.status != 200:
			t.finish(c) // an error reply asks for no tool
		case c.encoding != "" && c.encoding != "identity" && c.encoding != "gzip" && c.encoding != "deflate":
			return "the reply is compressed with an encoding other than gzip or deflate"
		case c.chunked:
			c.state = chunkSize
		case c.remain == 0:
			t.finish(c)
		default:
			c.state = inBody
		}
	case chunkSize:
		size, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 31)
		if err != nil {
			return "the reply's chunks cannot be followed"
		}
		if n == 0 {
			return t.end(c, emit) // trailers are not read
		}
		c.remain, c.state = int(n), chunkData
	case chunkEnd:
		if line != "" {
			return "the reply's chunks cannot be followed"
		}
		c.state = chunkSize
	}
	return ""
}

// content takes body bytes.
func (t *Tap) content(c *conn, b []byte, emit func(Call)) string {
	if c.encoding == "gzip" || c.encoding == "deflate" {
		return t.keep(c, b, maxCompressed)
	}
	if !c.sse {
		return t.keep(c, b, maxBody)
	}
	t.events(c, b, emit)
	return ""
}

func (t *Tap) keep(c *conn, b []byte, limit int) string {
	if len(c.body)+len(b) > limit || t.held+len(b) > maxHeld {
		return "the reply is larger than is kept"
	}
	t.held += len(b)
	c.body = append(c.body, b...)
	return ""
}

// events reads server-sent events line by line. A call is told as soon as its
// line is complete.
func (t *Tap) events(c *conn, b []byte, emit func(Call)) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		part := b
		if i >= 0 {
			part = b[:i]
		}
		if !c.skip {
			if len(c.line)+len(part) > maxLine {
				c.skip = true
			} else {
				c.line = append(c.line, part...)
			}
		}
		if i < 0 {
			return
		}
		b = b[i+1:]
		if data, ok := bytes.CutPrefix(c.line, []byte("data:")); ok && !c.skip {
			data = bytes.TrimSpace(data)
			if string(data) == "[DONE]" {
				c.calls.flush(emit)
			} else {
				c.calls.document(data, emit)
			}
		}
		clear(c.line)
		c.line, c.skip = c.line[:0], false
	}
}

// end is the end of the reply's body.
func (t *Tap) end(c *conn, emit func(Call)) string {
	defer t.finish(c)
	switch c.encoding {
	case "gzip", "deflate":
		var r io.ReadCloser
		var err error
		if c.encoding == "gzip" {
			r, err = gzip.NewReader(bytes.NewReader(c.body))
		} else {
			r, err = zlib.NewReader(bytes.NewReader(c.body))
		}
		if err != nil {
			return "the reply cannot be decompressed"
		}
		defer r.Close()
		plain, err := io.ReadAll(io.LimitReader(r, maxInflated+1))
		defer clear(plain)
		if err != nil || len(plain) > maxInflated {
			return "the reply cannot be decompressed"
		}
		if c.sse {
			t.events(c, plain, emit)
		} else {
			c.calls.document(plain, emit)
		}
	default:
		if !c.sse {
			c.calls.document(c.body, emit)
		}
	}
	c.calls.flush(emit)
	return ""
}
