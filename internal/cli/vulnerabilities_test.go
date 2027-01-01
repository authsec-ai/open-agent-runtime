package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/authsec-ai/open-agent-runtime/internal/vuln"
)

func TestVulnerabilities(t *testing.T) {
	answer, calls := "{}", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if answer == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	client, err := vuln.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	const medium = `{"vulns":[{"id":"GHSA-1","summary":"bad","database_specific":{"severity":"MODERATE"}}]}`
	for _, c := range []struct {
		name, answer, failOn string
		online               bool
		code                 int
		want                 string
	}{
		{"offline", medium, "", false, ExitOK, "Nothing was looked up"},
		{"clean", "{}", "low", true, ExitOK, "no known vulnerabilities"},
		{"report only", medium, "", true, ExitOK, "MEDIUM    GHSA-1  bad  (no fixed version listed)"},
		{"below", medium, "high", true, ExitOK, "1 known vulnerabilities in 1 of the 1 checked; 1 could not be checked"},
		{"at", medium, "medium", true, ExitSignal, "GHSA-1"},
		{"no severity", `{"vulns":[{"id":"GHSA-1"}]}`, "critical", true, ExitSignal, "UNKNOWN"},
		{"down", "", "low", true, ExitRemote, "NOT CHECKED"},
	} {
		answer, calls = c.answer, 0
		for _, asJSON := range []bool{false, true} {
			r := &vulnerabilitiesReport{Schema: vulnerabilitiesSchema, Components: []vuln.Component{
				{Names: []string{"a"}, Ecosystem: vuln.NPM, Package: "a", Version: "1.0.0", Where: []string{"here"}, Vulnerabilities: []vuln.Vulnerability{}},
				{Names: []string{"b"}, Ecosystem: vuln.NPM, Package: "b", Where: []string{"here"}, Vulnerabilities: []vuln.Vulnerability{}},
			}}
			var out bytes.Buffer
			err := runVulnerabilities(context.Background(), &out, r, client, c.online, asJSON, srv.URL, c.failOn)
			code := ExitOK
			var e *ExitError
			if errors.As(err, &e) {
				code = e.Code
			}
			if code != c.code {
				t.Errorf("%s: exit %d (%v), want %d", c.name, code, err, c.code)
			}
			if asJSON {
				var back vulnerabilitiesReport
				if err := json.Unmarshal(out.Bytes(), &back); err != nil || len(back.Components) != 2 || back.Components[1].Checked {
					t.Errorf("%s: JSON %v: %s", c.name, err, out.String())
				}
			} else if !strings.Contains(out.String(), c.want) {
				t.Errorf("%s: %s", c.name, out.String())
			}
		}
		if !c.online && calls != 0 {
			t.Errorf("%s: sent %d requests", c.name, calls)
		}
	}
	for _, args := range [][]string{{"--fail-on", "high"}, {"--api", "https://osv.example"}, {"--online", "--fail-on", "severe"}, {"--online", "--api", "http://osv.example"}} {
		cmd := newVulnerabilitiesCmd()
		cmd.SetArgs(args)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var e *ExitError
		if err := cmd.Execute(); !errors.As(err, &e) || e.Code != ExitUsage {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// A name from someone's settings can't draw a result of its own.
func TestVulnerabilitiesTableIsPlain(t *testing.T) {
	var out bytes.Buffer
	r := &vulnerabilitiesReport{Database: "x", Components: []vuln.Component{{Names: []string{"a\x1b[2K\n    no known vulnerabilities"},
		Package: "a", Version: "1.0.0", Where: []string{"/p\x1b[1m\r\nq"}, Error: "down"}}}
	if err := vulnerabilitiesTable(&out, r, ""); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.ContainsAny(s, "\x1b\r") || strings.Contains(s, "\n    no known") || !strings.Contains(s, "1 could not be looked up") {
		t.Errorf("%q", s)
	}
}
