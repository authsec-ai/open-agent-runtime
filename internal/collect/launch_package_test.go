package collect

import "testing"

// What follows the package belongs to the server: its -p may be a password.
func TestLaunchPackageStopsAtTheServer(t *testing.T) {
	for _, c := range []struct {
		command string
		args    []string
		want    string
	}{
		{"npx", []string{"-y", "db-mcp@2.0.0", "-u", "root", "-p", "3000"}, "db-mcp@2.0.0"},
		{"npx", []string{"-y", "db-mcp", "--package=x"}, "db-mcp"},
		{"npx", []string{"-p", "tools@1.0.0", "db-mcp"}, "tools@1.0.0"},
		{"uvx", []string{"-p", "3.12", "server==1.0", "--from", "x"}, "server==1.0"},
		{"uvx", []string{"--from", "pkg==1.0", "server"}, "pkg==1.0"},
	} {
		if l, _ := analyzeLaunch(c.command, c.args); l.Package != c.want {
			t.Errorf("%s %v = %q", c.command, c.args, l.Package)
		}
	}
}
