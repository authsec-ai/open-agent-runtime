package parse

import (
	"regexp"
	"strings"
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
	// curl -u user:password, https://user:password@host, mysql -ppassword
	{regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)[ =]?["']?[^\s:"']+:)[^\s"']+`), "${1}" + Redacted},
	{regexp.MustCompile(`(://[^\s:/@"']+:)[^\s/@"']+@`), "${1}" + Redacted + "@"},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^|;&]*?\s-p)[^\s"']+`), "${1}" + Redacted},
	{regexp.MustCompile(`(\bsshpass\s+-p\s*)("[^"]*"|'[^']*'|\S+)`), "${1}" + Redacted},
}

// Command scrubs a shell command line. It removes too much rather than too
// little: the log needs what was run, not with which secret.
func Command(line string) string {
	for _, s := range commandSecrets {
		line = s.re.ReplaceAllString(line, s.with)
	}
	return strings.Join(Args(strings.Fields(Text(line))), " ")
}
