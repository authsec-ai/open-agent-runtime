package parse

import (
	"regexp"
	"strings"
)

const (
	// shellWord is one argument, quoted or not.
	shellWord = `("(?:\\(?s:.)|[^"\\])*"|'[^']*'|(?:\\.|[^\s"'|;&\\])+)`
	// sameCommand is the text up to the next command. A line may go on after \.
	sameCommand = `(?:[^|;&\n]|\\\n)*?`
	// gap is the space between two arguments.
	gap = `(?:\s|\\\n)`
	// mongoShell is what tells the mongo shell from a host of that name. After
	// the password --port does not: the server takes it too ("docker run
	// --name mongo -p 1:1 mongo --port 1").
	mongoShell = `(?:-u|--(?:username|host|authenticationDatabase|eval)\b|["']?mongodb(?:\+srv)?://)`
	mongoPort  = `(?:--port\b|` + mongoShell + `)`
)

// commandSecrets are the places a shell command line carries a secret that
// Args, which sees words and not quotes, does not know.
var commandSecrets = []struct {
	re   *regexp.Regexp
	with string
}{
	// An Authorization or key header, in quotes or not.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|cookie|[a-z0-9-]*(?:api-?key|token|secret)[a-z0-9-]*)(\s*:\s*)[^'"\n]+`), "${1}${2}" + Redacted},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + Redacted},
	// "password": "x", password='x y', --password "x y"
	{regexp.MustCompile(`(?i)([a-z0-9_-]*(?:passw(?:or)?d|passwd|secret|token|api_?key|access_?key|private_?key)[a-z0-9_-]*["']?\s*[:=]?\s*)("[^"]*"|'[^']*')`), "${1}" + Redacted},
	{regexp.MustCompile(`(?i)([a-z0-9_-]*(?:passw(?:or)?d|passwd|secret|token|api_?key|access_?key|private_?key)[a-z0-9_-]*\s*=\s*)[^\s'"&|;]+`), "${1}" + Redacted},
	// docker login -u x -p password, and the same of other registries and clouds.
	// Only options may stand before "login": "docker run -p 80:80" is a port.
	{regexp.MustCompile(`(\b(?:docker|podman|nerdctl|buildah|skopeo|oras|crane\s+auth|helm\s+registry|az(?:\s+acr)?|oc|cf)(?:\s+-[^\s|;&]+(?:\s+[^-\s|;&][^\s|;&]*)?)*\s+login\b` + sameCommand + `\s-p(?:\s*=\s*|` + gap + `*))` + shellWord), "${1}" + Redacted},
	// redis-cli -a password, mongosh -p password, openssl -passin pass:password
	{regexp.MustCompile(`(\bredis-cli\b` + sameCommand + `\s-a` + gap + `+)` + shellWord), "${1}" + Redacted},
	{regexp.MustCompile(`(\bmongo(?:sh|dump|restore|export|import)(?:\s` + sameCommand + `)?\s-p` + gap + `*)` + shellWord), "${1}" + Redacted},
	// The old shell is called what its server's host and container often are
	// ("ssh mongo mkdir -p /data"): only beside something the shell takes.
	{regexp.MustCompile(`(\bmongo(?:\s` + sameCommand + `)?\s` + mongoPort + sameCommand + `\s-p` + gap + `*)` + shellWord), "${1}" + Redacted},
	{regexp.MustCompile(`(\bmongo(?:\s` + sameCommand + `)?\s-p` + gap + `*)` + shellWord + `(` + sameCommand + `\s` + mongoShell + `)`), "${1}" + Redacted + "${3}"},
	{regexp.MustCompile(`(\s-pass(?:in|out)?\s+["']?pass:)[^\s"']+`), "${1}" + Redacted},
	// curl -u "user:pass word", curl -sSu user:password
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)[ =]?"[^\s:"]+:)[^"]+`), "${1}" + Redacted},
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)[ =]?'[^\s:']+:)[^']+`), "${1}" + Redacted},
	{regexp.MustCompile(`(\bcurl\b` + sameCommand + `\s(?:-[A-Za-z]*[uU]|--proxy-user)[ =]?["']?[^\s:"'-][^\s:"']*:)[^\s"']+`), "${1}" + Redacted},
	// curl -u user:password, https://user:password@host, mysql -ppassword
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)[ =]?["']?[^\s:"']+:)[^\s"']+`), "${1}" + Redacted},
	{regexp.MustCompile(`(://[^\s:/@"']+:)[^\s/@"']+@`), "${1}" + Redacted + "@"},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqlimport|mariadb|mysqladmin)\b` + sameCommand + `\s-p)` + shellWord), "${1}" + Redacted},
	{regexp.MustCompile(`(\bsshpass\s+-p\s*)("[^"]*"|'[^']*'|\S+)`), "${1}" + Redacted},
}

// Command scrubs a shell command line. It removes too much rather than too
// little: the log needs what was run, not with which secret.
func Command(line string) string {
	for _, s := range commandSecrets {
		line = s.re.ReplaceAllString(line, s.with)
	}
	return strings.Join(Args(strings.Fields(Text(pastQuotes(line)))), " ")
}

// pastQuotes finds the secrets that come after a quoted argument with one of
// |;& in it, which does not end the command ("mongodb://h/?a=1&b=2" -p x).
func pastQuotes(line string) string {
	for _, s := range commandSecrets {
		if !strings.Contains(s.re.String(), sameCommand) {
			continue
		}
		masked, quoted := maskQuotes(line)
		if masked == line {
			break
		}
		var out []byte
		last := 0
		// The masked line only says where: it has the same length.
		for _, m := range s.re.FindAllStringSubmatchIndex(masked, -1) {
			if quoted[m[0]] {
				continue // a script in quotes: its separators do end a command
			}
			if len(m) > 5 && m[4] >= 0 && (line[m[4]] == '-' || strings.HasPrefix(line[m[4]:], Redacted)) {
				// The next option, which may hold the secret itself, or a
				// secret already hidden, with an option stuck to it.
				continue
			}
			out = append(out, line[last:m[0]]...)
			out = s.re.ExpandString(out, s.with, line, m)
			last = m[1]
		}
		line = string(append(out, line[last:]...))
	}
	return line
}

// maskQuotes replaces what would end a command, but stands in quotes, and says
// which bytes stand in quotes. A quote that is never closed quotes nothing.
func maskQuotes(line string) (string, []bool) {
	b, quoted := []byte(line), make([]bool, len(line))
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' {
			i++
			continue
		}
		if b[i] != '"' && b[i] != '\'' {
			continue
		}
		end := i + 1
		for end < len(b) && b[end] != b[i] {
			if b[end] == '\\' && b[i] == '"' {
				end++
			}
			end++
		}
		if end >= len(b) {
			break
		}
		for k := i + 1; k < end; k++ {
			quoted[k] = true
			if strings.IndexByte("|;&\n", b[k]) >= 0 {
				b[k] = '_'
			}
		}
		i = end
	}
	return string(b), quoted
}
