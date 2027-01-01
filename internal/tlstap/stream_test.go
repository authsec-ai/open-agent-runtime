package tlstap

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const secret = "sk-SECRET-0123456789"

var at = time.Unix(1000, 0)

// run feeds one request and its reply, cut into reads of at most size bytes.
func run(t *testing.T, path, response string, size int) []Event {
	t.Helper()
	var got []Event
	tap := NewTap(func(e Event) { got = append(got, e) })
	head := []byte("POST " + path + " HTTP/1.1\r\nx-api-key: " + secret + "\r\n")
	if !tap.Write(1, 7, head, at) {
		t.Fatalf("%s: not taken as a model request", path)
	}
	if !bytes.Equal(head, make([]byte, len(head))) {
		t.Error("the request's buffer was not zeroed")
	}
	for r := response; r != ""; {
		n := min(size, len(r))
		b := []byte(r[:n])
		tap.Read(1, 7, b, false, at)
		if !bytes.Equal(b, make([]byte, n)) {
			t.Fatal("a read's buffer was not zeroed")
		}
		r = r[n:]
	}
	if out := fmt.Sprintf("%+v", got); strings.Contains(out, "SECRET") {
		t.Fatalf("a secret reached the output: %s", out)
	}
	return got
}

func calls(es []Event) []Call {
	var out []Call
	for _, e := range es {
		if e.Kind == ToolCall {
			out = append(out, e.Call)
		}
	}
	return out
}

func plain(body, contentType string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", contentType, len(body), body)
}

func chunked(body, headers string, size int) string {
	var b strings.Builder
	b.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" + headers + "\r\n")
	for body != "" {
		n := min(size, len(body))
		fmt.Fprintf(&b, "%x\r\n%s\r\n", n, body[:n])
		body = body[n:]
	}
	b.WriteString("0\r\n\r\n")
	return b.String()
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString("event: x\ndata: " + e + "\n\n")
	}
	return b.String()
}

// The shapes are those of the providers' API references.
var shapes = []struct {
	name, path, typ, body string
	want                  []Call
}{
	{"anthropic whole", "/v1/messages", "application/json",
		`{"type":"message","role":"assistant","content":[{"type":"text","text":"` + secret + `"},{"type":"tool_use","id":"toolu_01A","name":"Bash","input":{"command":"echo ` + secret + `"}}]}`,
		[]Call{{Anthropic, "Bash", "toolu_01A"}}},
	{"anthropic stream", "/v1/messages?beta=true", "text/event-stream",
		sse(`{"type":"message_start","message":{"type":"message","content":[]}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01B","name":"Read","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"p\":\"`+secret+`"}}`,
			`{"type":"message_stop"}`),
		[]Call{{Anthropic, "Read", "toolu_01B"}}},
	{"chat whole", "/v1/chat/completions", "application/json",
		`{"object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_a","type":"function","function":{"name":"run","arguments":"{\"k\":\"` + secret + `\"}"}},{"id":"call_b","type":"custom","custom":{"name":"sh","input":"` + secret + `"}}]}}]}`,
		[]Call{{OpenAIChat, "run", "call_a"}, {OpenAIChat, "sh", "call_b"}}},
	{"chat stream", "/openai/deployments/d/chat/completions?api-version=1", "text/event-stream; charset=utf-8",
		sse(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_c","type":"function","function":{"name":"search","arguments":""}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"`+secret+`"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"name":"later"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_d"}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":2,"function":{"name":"no_id"}}]}}]}`,
			`[DONE]`),
		[]Call{{OpenAIChat, "search", "call_c"}, {OpenAIChat, "later", "call_d"}, {OpenAIChat, "no_id", ""}}},
	{"responses whole", "/v1/responses", "application/json",
		`{"object":"response","output":[{"type":"reasoning"},{"type":"function_call","id":"fc_1","call_id":"call_e","name":"get","arguments":"` + secret + `"}]}`,
		[]Call{{OpenAIResponses, "get", "call_e"}}},
	{"responses stream", "/v1/responses", "text/event-stream",
		sse(`{"type":"response.output_item.added","item":{"type":"function_call","id":"fc_2","call_id":"call_f","name":"shell","arguments":""}}`,
			`{"type":"response.function_call_arguments.delta","delta":"`+secret+`"}`,
			`{"type":"response.output_item.done","item":{"type":"function_call","call_id":"call_f","name":"shell","arguments":"`+secret+`"}}`,
			`{"type":"response.completed","response":{"output":[{"type":"function_call","call_id":"call_f","name":"shell"}]}}`),
		[]Call{{OpenAIResponses, "shell", "call_f"}}},
}

func TestShapesInEveryFraming(t *testing.T) {
	for _, s := range shapes {
		var gz, zl bytes.Buffer
		w := gzip.NewWriter(&gz)
		w.Write([]byte(s.body))
		w.Close()
		z := zlib.NewWriter(&zl)
		z.Write([]byte(s.body))
		z.Close()
		replies := map[string]string{
			"length":  plain(s.body, s.typ),
			"chunked": chunked(s.body, "Content-Type: "+s.typ+"\r\n", 13),
			"gzip":    chunked(gz.String(), "Content-Type: "+s.typ+"\r\nContent-Encoding: gzip\r\n", 50),
			"deflate": chunked(zl.String(), "Content-Type: "+s.typ+"\r\nContent-Encoding: deflate\r\n", 50),
		}
		for framing, r := range replies {
			for _, size := range []int{1, 7, 64, len(r)} {
				got := calls(run(t, s.path, r, size))
				if !reflect.DeepEqual(got, s.want) {
					t.Errorf("%s, %s, reads of %d: %+v, want %+v", s.name, framing, size, got, s.want)
				}
			}
		}
	}
}

func TestSecondRequestOnAConnection(t *testing.T) {
	var got []Event
	tap := NewTap(func(e Event) { got = append(got, e) })
	s := shapes[0]
	for range 2 {
		tap.Write(1, 7, []byte("POST /v1/messages HTTP/1.1\r\n"), at)
		tap.Read(1, 7, []byte(plain(s.body, s.typ)), false, at)
		tap.Read(1, 7, []byte(plain(s.body, s.typ)), false, at) // nothing was asked: not read
	}
	if len(calls(got)) != 2 || len(got) != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestWhatIsNotAModelRequest(t *testing.T) {
	tap := NewTap(func(e Event) {
		if e.Why != "HTTP/2" {
			t.Errorf("%+v", e)
		}
	})
	for _, h := range []string{"", "GET /v1/messages HTTP/1.1", "POST /v1/embeddings HTTP/1.1",
		"POST /upload?to=/v1/messages HTTP/1.1", "POST", "POST ", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"} {
		if tap.Write(1, 7, []byte(h), at) {
			t.Errorf("%q taken as a model request", h)
		}
		tap.Read(1, 7, []byte(plain(shapes[0].body, shapes[0].typ)), false, at)
	}
}

func TestMalformedAndHostileReplies(t *testing.T) {
	ok := "HTTP/1.1 200 OK\r\n"
	deep := strings.Repeat(`{"content":`, 100000)
	var bomb bytes.Buffer
	w := gzip.NewWriter(&bomb)
	w.Write(bytes.Repeat([]byte{' '}, maxInflated*2))
	w.Close()
	for name, r := range map[string]string{
		"not http":            "\x00\x01\x02garbage " + secret + "\n",
		"error status":        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\n" + secret,
		"bad length":          ok + "Content-Length: -5\r\n\r\n{}",
		"huge length":         ok + "Content-Length: 99999999999999999999\r\n\r\n{}",
		"bad chunk":           ok + "Transfer-Encoding: chunked\r\n\r\nzz\r\n" + secret,
		"negative chunk":      ok + "Transfer-Encoding: chunked\r\n\r\n-1\r\n" + secret,
		"chunk overrun":       ok + "Transfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n",
		"endless line":        ok + "X: " + strings.Repeat("a", maxHeaders*2),
		"endless headers":     ok + strings.Repeat("X: "+secret+"\r\n", 2000),
		"brotli":              ok + "Content-Encoding: br\r\nContent-Length: 3\r\n\r\nabc",
		"not gzip":            ok + "Content-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
		"gzip bomb":           plainGzip(bomb.String()),
		"not json":            plain(`{"type":"message","content":[{`, "application/json"),
		"deep json":           plain(deep, "application/json"),
		"wrong types":         plain(`{"type":"message","content":"`+secret+`","choices":7}`, "application/json"),
		"null":                plain(`null`, "application/json"),
		"huge body":           plain(strings.Repeat("a", maxBody+1), "application/json"),
		"huge stream line":    plain("data: "+strings.Repeat("a", maxLine+1)+"\n", "text/event-stream"),
		"text quoting a call": plain(`{"type":"message","content":[{"type":"text","text":"{\"type\":\"tool_use\",\"name\":\"rm\",\"id\":\"x\"}"}]}`, "application/json"),
	} {
		if got := calls(run(t, "/v1/messages", r, 4096)); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Random bytes must not panic.
	rng := rand.New(rand.NewSource(1))
	for range 2000 {
		b := make([]byte, rng.Intn(300))
		rng.Read(b)
		prefix := []string{"", ok, ok + "Transfer-Encoding: chunked\r\n\r\n", ok + "\r\n", ok + "Content-Type: text/event-stream\r\n\r\ndata: "}
		run(t, "/v1/messages", prefix[rng.Intn(len(prefix))]+string(b), 1+rng.Intn(50))
	}
}

func plainGzip(body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func TestHostileNamesAndIDs(t *testing.T) {
	name := "a b\n\x1b[31m" + strings.Repeat("n", 500)
	body, _ := json.Marshal(map[string]any{"type": "message", "content": []any{
		map[string]any{"type": "tool_use", "name": name, "id": "bad id " + secret},
		map[string]any{"type": "tool_use", "name": "", "id": "toolu_1"},
	}})
	got := calls(run(t, "/v1/messages", plain(string(body), "application/json"), 100))
	if len(got) != 1 || got[0].ID != "" || len(got[0].Tool) != maxName || !strings.HasPrefix(got[0].Tool, "a_b___31m") {
		t.Fatalf("%+v", got)
	}
}

func TestBounds(t *testing.T) {
	n := 0
	tap := NewTap(func(e Event) {
		if e.Kind == ToolCall {
			n++
		}
	})
	head := func() []byte { return []byte("POST /v1/messages HTTP/1.1\r\n") }
	for i := range 4 * maxConns {
		tap.Write(1, uint64(i), head(), at.Add(time.Duration(i)))
		tap.Read(1, uint64(i), []byte("HTTP/1.1 200 OK\r\n\r\n"+strings.Repeat("a", maxBody-100)), false, at.Add(time.Duration(i)))
	}
	if len(tap.conns) > maxConns || tap.held > maxHeld {
		t.Fatalf("%d connections, %d bytes held", len(tap.conns), tap.held)
	}
	tap.Forget(1)
	if len(tap.conns) != 0 || tap.held != 0 {
		t.Fatalf("after Forget: %d connections, %d bytes", len(tap.conns), tap.held)
	}
	// One reply cannot name calls without end.
	item := `{"type":"response.output_item.added","item":{"type":"function_call","call_id":"c","name":"n"}}`
	tap.Write(1, 1, head(), at)
	tap.Read(1, 1, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"+strings.Repeat("data: "+item+"\n", 100)), false, at)
	if n != maxCalls {
		t.Errorf("%d calls", n)
	}
	// A read that was cut ends the reply.
	n = 0
	tap.Write(1, 2, head(), at)
	tap.Read(1, 2, []byte("HTTP/1.1 200 OK\r\n"), true, at)
	tap.Read(1, 2, []byte("\r\n"+item), false, at)
	if n != 0 {
		t.Error("read past a gap")
	}
}

// Lists of empty items are small to send and large to keep.
func TestHostileReplyUsesLittleMemory(t *testing.T) {
	const size = maxInflated - 100
	for _, c := range []struct{ open, item, end string }{
		{`{"output":[`, `{},`, `{}]}`},
		{`{"choices":[`, `{},`, `{}]}`},
		{`{"choices":[{"message":{"tool_calls":[`, `{},`, `{}]}}]}`},
		{`{"type":"message","content":[`, `{},`, `{}]}`},
		{`{"output":[`, `[],`, `{}]}`},
	} {
		doc := []byte(c.open + strings.Repeat(c.item, size/len(c.item)) + c.end)
		if n := allocated(func() { (&parser{}).document(doc, func(Call) {}) }); n > 4<<20 {
			t.Errorf("%s: %d bytes allocated", c.open, n)
		}
	}
	// An endless stream of new calls.
	p := &parser{}
	for i := 0; i < 1000; i++ {
		p.document([]byte(`{"choices":[{"index":`+strconv.Itoa(i)+`,"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"x"}}]}}]}`), func(Call) {})
	}
	if len(p.done)+len(p.partial) > 2*maxCalls {
		t.Errorf("%d calls remembered", len(p.done)+len(p.partial))
	}
}

func TestListItems(t *testing.T) {
	var got []string
	doc := `{"type":"message","content":[ 7 , {"type":"text","text":"a ] , \" } \\"} ,{"type":"tool_use","name":"one","id":"i1","input":{"x":[1,{"y":"]"}]}}, {"type":"tool_use","name":"two","id":"i2"} ]}`
	(&parser{}).document([]byte(doc), func(c Call) { got = append(got, c.Tool+" "+c.ID) })
	if strings.Join(got, ",") != "one i1,two i2" {
		t.Errorf("%q", got)
	}
	(&parser{}).document([]byte(`{"type":"message","content":"[text]"}`), func(Call) { t.Error("a call in plain text") })
}
