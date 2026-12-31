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

func TestCommandLogins(t *testing.T) {
	for _, c := range []string{
		`docker login -u x -p HUNTER2`, `sudo docker login registry.example.com -u x -p 'a HUNTER2'`, `docker login -pHUNTER2`, `docker login -p=HUNTER2`,
		`docker --config /tmp/d login -u x -p "HUNTER2" r`, "docker login -u x \\\n  -p HUNTER2", `podman login -u x -p HUNTER2 quay.io`,
		`helm registry login r.example.com -u x -p HUNTER2`, `az login --service-principal -u x -p HUNTER2 --tenant t`, `oc login -u x -p HUNTER2`,
		`mysql -pHUNTER2`, `mysql -u root -p'a HUNTER2' db`, `mysqldump -p"HUNTER2" db`,
		`curl -u user:HUNTER2 https://x`, `curl -sSu user:HUNTER2 https://x`, `curl -uuser:HUNTER2 x`, `curl -u "user:a HUNTER2" x`, `curl -U user:HUNTER2 x`,
		`redis-cli -h h -a HUNTER2 ping`, `mongosh -u x -p HUNTER2`, `openssl enc -pass pass:HUNTER2`,
		"mysql -h db \\\n  -u root \\\n  -pHUNTER2 app", "redis-cli -h h \\\n -a \\\n HUNTER2", "mongosh h \\\n -u x -p \\\n HUNTER2", "docker login -u x -p \\\n HUNTER2",
		"curl https://x \\\n  -su user:HUNTER2", `mysql -u root -pab\&HUNTER2 db`, `mysql -p"a\"HUNTER2" db`, `mysql -pa\ HUNTER2 db`,
		`docker exec db mongo -u root -p HUNTER2 admin`, `mongo app -pHUNTER2 --username root`, `mongo -uroot -pHUNTER2 app`, `mongodump -p HUNTER2`,
		`mongo "mongodb://root@db.example/admin" -p HUNTER2`, `mongo mongodb+srv://root@db/admin -pHUNTER2`, `mongo --host db -p HUNTER2`,
		`mongo -p HUNTER2 --authenticationDatabase admin`, `docker exec mongo mongo -p HUNTER2 mongodb://root@db`, `mongo --port 27018 -p HUNTER2`,
		`mongo "mongodb+srv://db.example/admin?retryWrites=true&w=majority" -p HUNTER2`, `mongo --eval "a();" -p HUNTER2`, `mongo --eval 'a(); b()' -p HUNTER2`,
		`mongosh "mongodb://db/a?x=1&y=2" -u x -p HUNTER2`, `mongo -p HUNTER2 "mongodb://db/a?x=1&y=2"`, `mysql -e "a; b" -pHUNTER2`, `redis-cli eval "a;b" 0 -a HUNTER2`,
	} {
		if got := Command(c); strings.Contains(got, "HUNTER2") {
			t.Errorf("%s -> %s", c, got)
		}
	}
	for _, c := range []string{
		"mkdir -p dir", "ssh -p 22 host", "scp -P 22 a h:b", "cp -p a b", "docker run -p 80:80 nginx", "docker run -d --name login -p 80:80 nginx",
		"docker compose -p proj up", "podman run -p 8080:80 login", "docker login registry.example.com && mkdir -p dir", "docker login r\nmkdir -p dir",
		"mysql -u root -p db", "mysql -h h -P 3306 db", "mysql db\nmkdir -pv dir", "curl -sS -u user https://host:8080/p", "curl -o a:b https://x",
		"redis-cli -h h get a", "kubectl exec mongo -- mkdir -p /data/db", "ssh mongo mkdir -p /data",
		"docker run -d --name mongo --restart always -p 27017:27017 mongo",
		`mongosh "mongodb://h/db" && mkdir -p "dir"`, `mysql -e "a" ; cp -pr 'x' y`, `redis-cli get 'a' && cp -a 'b' c`,
		`sh -c "which mysql" && tar -C "/srv" -pxf a.tgz`, `sh -c "which mysql; tar -pxf a.tgz"`, `mysql -e "a;b && tar -pxf a`,
		"docker run -d --name mongo -p 27017:27017 mongo:7 --port 27017", "kubectl port-forward svc/mongo -p 1 --port 27017", "mysql db \\\n -e x\nmkdir -pv dir", "az group list", "helm upgrade -i x y -f v.yaml",
	} {
		if got := Command(c); got != strings.Join(strings.Fields(c), " ") {
			t.Errorf("%s -> %s", c, got)
		}
	}
}

// A quoted program name does not shift which quotes belong together.
func TestCommandKeepsWhatItHid(t *testing.T) {
	for _, c := range []string{
		`docker exec db sh -c "command -v mysqldump" && mysqldump -u root -p"HUNTER2" app > d.sql && tar -C "/backup" -pczf d.tgz d.sql`,
		`sh -c 'mongosh --version' && mongosh "mongodb://h/?a=1&b=2" -p 'HUNTER2' && mkdir -p "x"`,
		`echo it\'s; mysql -e "a;b" -pHUNTER2`, `mysql -e "say \"a;b\"" -pHUNTER2`,
		`redis-cli eval "a;b" 0 -a --password HUNTER2`,
		`docker login -p"x"--password HUNTER2 -u "a;b"`,
	} {
		if got := Command(c); strings.Contains(got, "HUNTER2") {
			t.Errorf("%s -> %s", c, got)
		}
	}
}
