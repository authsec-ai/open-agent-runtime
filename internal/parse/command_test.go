package parse

import (
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	for _, c := range []string{
		`curl -H "Authorization: Bearer abcdefHUNTER2" https://x`, `curl -H 'X-Api-Key: HUNTER2' https://x`, `curl -H Authorization:HUNTER2 x`,
		`export AWS_SECRET_ACCESS_KEY=abc/HUNTER2 && ls`, `mysql -u root -pHUNTER2 db`, `curl -u user:HUNTER2 https://x`, `curl -u 'user:HUNTER2' x`,
		`curl https://bob:HUNTER2@x.com/a`, `echo '{"password": "HUNTER2"}' > a`, `psql "password=HUNTER2 host=x"`, `x --password "a HUNTER2"`,
		`x --token HUNTER2`, `DB_PASSWORD='a HUNTER2' run`, `sshpass -p HUNTER2 ssh h`, `curl --cookie "a" -H "Cookie: id=HUNTER2" x`,
	} {
		if got := Command(c); strings.Contains(got, "HUNTER2") {
			t.Errorf("%s -> %s", c, got)
		}
	}
	for _, c := range []string{"git commit -m 'fix parser' && go test ./...", "ls -u a:b.txt | sort -u", "docker run -p 80:80 -u 1000 x", "mysql -u root db", "cat a | grep -p x"} {
		if got := Command(c); strings.Contains(got, Redacted) && !strings.HasPrefix(c, "ls -u") {
			t.Errorf("%s -> %s", c, got)
		}
	}
}
