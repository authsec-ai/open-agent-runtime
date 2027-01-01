package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// DefaultAPI is OSV's public service, run by Google.
const DefaultAPI = "https://api.osv.dev"

// Severities, worst first.
const (
	Critical = "critical"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
	Unknown  = "unknown" // the database gives none
)

// Rank orders severities; higher is worse.
func Rank(s string) int {
	return map[string]int{Low: 1, Medium: 2, High: 3, Critical: 4}[s]
}

// Vulnerability is one known vulnerability of a component's version.
type Vulnerability struct {
	ID       string `json:"id"` // the CVE when there is one
	Advisory string `json:"advisory"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	FixedIn  string `json:"fixed_in,omitempty"` // "" when no fixed version is listed
}

const (
	maxAnswer = 32 << 20
	maxPages  = 20
	parallel  = 4
)

// Client looks packages up. It sends their names and versions, nothing else.
type Client struct {
	api  string
	http *http.Client
}

// NewClient returns a client of the OSV service at api.
func NewClient(api string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(api, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("not a web address")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return nil, errors.New("must use https")
	}
	return &Client{api: u.String(), http: &http.Client{Timeout: 30 * time.Second,
		// Only the address the user gave is sent anything.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Check looks up every component with a version, and returns how many could not
// be looked up. A failed lookup is an error on its component: it must not read
// as "nothing known".
func (c *Client) Check(ctx context.Context, comps []Component) (failed int) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, parallel)
	for i := range comps {
		if comps[i].Version == "" {
			continue
		}
		wg.Add(1)
		go func(k *Component) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			v, err := c.query(ctx, k)
			if err != nil {
				k.Error = Printable(err.Error(), 200)
				return
			}
			k.Checked, k.Vulnerabilities, k.UpdateTo = true, summarise(v, k), updateTo(v, k)
		}(&comps[i])
	}
	wg.Wait()
	for _, k := range comps {
		if k.Error != "" {
			failed++
		}
	}
	return failed
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Withdrawn string   `json:"withdrawn"`
	Specific  struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package  osvPackage `json:"package"`
		Versions []string   `json:"versions"`
		Ranges   []osvRange `json:"ranges"`
	} `json:"affected"`
}

type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

func (c *Client) query(ctx context.Context, k *Component) ([]osvVuln, error) {
	var all []osvVuln
	for page, token := 0, ""; ; page++ {
		if page == maxPages {
			return nil, errors.New("the answer has too many pages")
		}
		body, err := json.Marshal(map[string]any{"package": osvPackage{k.Ecosystem, k.Package}, "version": k.Version, "page_token": token})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+"/v1/query", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
		resp.Body.Close()
		switch {
		case err != nil:
			return nil, err
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("the service answered %s", resp.Status)
		case len(raw) > maxAnswer:
			return nil, errors.New("the answer is too large")
		}
		var out struct {
			Vulns []osvVuln `json:"vulns"`
			Next  string    `json:"next_page_token"`
		}
		// "{}" is how the service says nothing is known. Anything that is not an
		// object is no answer.
		if err := json.Unmarshal(raw, &out); err != nil || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			return nil, errors.New("the answer could not be read")
		}
		all = append(all, out.Vulns...)
		if token = out.Next; token == "" {
			return all, nil
		}
	}
}

// summarise merges the advisories of one vulnerability (GitHub's and PyPI's
// carry the same CVE), worst first.
func summarise(all []osvVuln, k *Component) []Vulnerability {
	out, at := []Vulnerability{}, map[string]int{}
	for _, v := range all {
		if v.Withdrawn != "" || v.ID == "" {
			continue
		}
		id := v.ID
		for _, a := range v.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				id = a
				break
			}
		}
		text := v.Summary
		if text == "" {
			text, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
		}
		n := Vulnerability{ID: Printable(id, 60), Advisory: Printable(v.ID, 60), Severity: severityOf(v.Specific.Severity),
			Summary: Printable(text, 300), FixedIn: fixedIn(v, k)}
		i, ok := at[id]
		if !ok {
			at[id] = len(out)
			out = append(out, n)
			continue
		}
		if Rank(n.Severity) > Rank(out[i].Severity) {
			out[i].Severity, out[i].Advisory = n.Severity, n.Advisory
		}
		if out[i].FixedIn == "" {
			out[i].FixedIn = n.FixedIn
		}
		if out[i].Summary == "" {
			out[i].Summary = n.Summary
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := Rank(out[i].Severity), Rank(out[j].Severity); a != b {
			return a > b
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func severityOf(v any) string {
	s, _ := v.(string)
	switch s = strings.ToLower(s); s {
	case Critical, High, Medium, Low:
		return s
	case "moderate":
		return Medium
	}
	return Unknown
}

// of says whether p is k's package.
func (p osvPackage) of(k *Component) bool {
	if k.Ecosystem == PyPI {
		p.Name = pypiName(p.Name)
	}
	return p.Ecosystem == k.Ecosystem && p.Name == k.Package
}

// updateTo is the lowest version that none of all still affects, leaving out
// those without a fix. A fix made on two release lines leaves a gap between
// them, so the highest "fixed in" is not always enough. "" when there is none.
func updateTo(all []osvVuln, k *Component) string {
	at := *k
	for changed := true; changed; {
		changed = false
		for _, v := range all {
			if v.Withdrawn != "" || v.ID == "" || fixedIn(v, k) == "" || at.Version != k.Version && !v.affects(&at) {
				continue
			}
			next := fixedIn(v, &at)
			if next == "" {
				return ""
			}
			at.Version, changed = next, true
		}
	}
	if at.Version == k.Version {
		return ""
	}
	return at.Version
}

// affects says whether v lists k's version as affected.
func (v osvVuln) affects(k *Component) bool {
	for _, a := range v.Affected {
		if !a.Package.of(k) {
			continue
		}
		for _, x := range a.Versions {
			if x == k.Version {
				return true
			}
		}
		for _, r := range a.Ranges {
			if r.Type != "GIT" && r.covers(k.Version) {
				return true
			}
		}
	}
	return false
}

func (r osvRange) covers(v string) bool {
	type event struct{ kind, at string }
	var events []event
	for _, e := range r.Events {
		for kind, at := range e {
			events = append(events, event{kind, at})
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return Compare(events[i].at, events[j].at) < 0 })
	in := false
	for _, e := range events {
		c := Compare(v, e.at)
		switch {
		case e.kind == "introduced" && (e.at == "0" || c >= 0):
			in = true
		case e.kind == "fixed" && c >= 0, e.kind == "last_affected" && c > 0:
			in = false
		}
	}
	return in
}

// fixedIn is the lowest fixed version after k's, of k's package.
func fixedIn(v osvVuln, k *Component) string {
	best := ""
	for _, a := range v.Affected {
		if !a.Package.of(k) {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; r.Type != "GIT" && version.MatchString(f) && Compare(f, k.Version) > 0 && (best == "" || Compare(f, best) < 0) {
					best = f
				}
			}
		}
	}
	return best
}

// Compare orders two versions by their leading numbers, which is enough to pick
// a version to update to. A pre-release comes before its release.
func Compare(a, b string) int {
	na, ra := numbers(a)
	nb, rb := numbers(b)
	for i := 0; i < len(na) || i < len(nb); i++ {
		x, y := 0, 0
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ra == rb:
		return 0
	case ra == "":
		return -afterRelease(rb)
	case rb == "":
		return afterRelease(ra)
	}
	return strings.Compare(ra, rb)
}

// afterRelease is 1 for a Python post-release, -1 for a pre-release.
func afterRelease(rest string) int {
	if strings.HasPrefix(rest, "post") {
		return 1
	}
	return -1
}

func numbers(v string) (out []int, rest string) {
	v, _, _ = strings.Cut(v, "+")
	for v != "" {
		i := 0
		for i < len(v) && v[i] >= '0' && v[i] <= '9' {
			i++
		}
		n, err := strconv.Atoi(v[:i])
		if err != nil {
			return out, v
		}
		out, v = append(out, n), v[i:]
		if !strings.HasPrefix(v, ".") {
			return out, v
		}
		v = v[1:]
	}
	return out, ""
}

// Printable is s on one line without control characters, for text from the
// network or from settings that is written to a terminal.
func Printable(s string, max int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max-3]) + "..."
	}
	return s
}
