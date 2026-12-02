package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The test binary doubles as passbw itself, see cli.
func TestMain(m *testing.M) {
	if os.Getenv("PASSBW_TEST_RUN") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Vectors computed with Python's hashlib and OpenSSL.
func TestCrypto(t *testing.T) {
	for _, tt := range []struct {
		kdf        kdfParams
		wrap, hash string
	}{
		{kdfParams{0, 600000, 0, 0}, "4c2cd939d23c2383123eabb7499eb62bfca0696b841e2f45c251d60fd19c451bdff2ef424486b3aada57a53170481b38e7a63b169fb6863a3737b50a517d0c9f", "86AKg1E0JlZDw5Rr+Bs0DJmD2IcUx0i4w4wadQm7E4E="},
		{kdfParams{1, 3, 64, 4}, "c9f5df49f70e9cd4cb58d660c9ace64d1ed379110677c5decf1ae38e0f2d04ee095663f0be7b52f2b56e32306fa3cbbf54c4a189b945054de9671a9b5278c168", "Yz604r8BKPIwoKyU7FqTpblZHJrPBnKUJFDsaeQflD0="},
	} {
		wrap, hash, err := deriveMasterKey("user@example.com", "correct horse", tt.kdf)
		if err != nil || hex.EncodeToString(wrap) != tt.wrap || hash != tt.hash {
			t.Errorf("KDF %d: got %x %s %v", tt.kdf.Kdf, wrap, hash, err)
		}
	}
	if _, _, err := deriveMasterKey("a", "b", kdfParams{0, 1, 0, 0}); err == nil {
		t.Error("weak KDF accepted")
	}

	key := make(symKey, 64)
	for i := range key {
		key[i] = byte(i)
	}
	const enc = "2.AAECAwQFBgcICQoLDA0ODw==|cA+rPHuR+UdW+6orQWNhCg==|IzT00fLGB/4ocHrQUCWooFGAn2EEzNp91gCgFW8w+Z0="
	if b, err := key.decrypt(enc); err != nil || string(b) != "héllo vault" {
		t.Errorf("got %q, %v", b, err)
	}
	for _, bad := range []string{"", "2.", "2.a|b", "0.AAAA|AAAA", strings.Replace(enc, "2.A", "2.B", 1), "2.||"} {
		if _, err := key.decrypt(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, s := range []string{"", "x", strings.Repeat("y", 16), strings.Repeat("z", 1000)} {
		if b, err := key.decrypt(key.encrypt([]byte(s))); err != nil || string(b) != s {
			t.Errorf("round trip of %q: %q, %v", s, b, err)
		}
	}
}

func TestParseContent(t *testing.T) {
	got := parseContent(typeLogin, "s3cret\nlogin: alice\nURL: https://a.example\nurl: https://b.example\n"+
		"otpauth://totp/x?secret=ABC\nPIN: 1234\nhttps://not.a.key\nfoo: bar\n", true)
	want := Content{
		Password: "s3cret",
		Attrs:    map[string]string{"username": "alice", "totp": "otpauth://totp/x?secret=ABC"},
		URIs:     []string{"https://a.example", "https://b.example"},
		Fields:   []Field{{"PIN", "1234"}},
		Notes:    "https://not.a.key\nfoo: bar",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

func TestValue(t *testing.T) {
	it := &Item{Type: typeLogin, Content: parseContent(typeLogin, "pw\nusername: alice\nurl: https://a\nPIN: 12\n", true)}
	for name, want := range map[string]string{
		"username": "alice", "Login": "alice", "url": "https://a", "pin": "12", "password": "pw", "totp": "", "nope": "",
	} {
		if got := it.value(name); got != want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func FuzzRoundTrip(f *testing.F) {
	f.Add("pw", "alice", "https://x", "name", "value", "notes")
	f.Add("", "", "", "", "", "")
	f.Add("quoted-password: ", "|", "a\nb", "username", "\n", "\n")
	f.Add("a\nb", "x\n  y", "|\n", "a: b", "|", "key: value\n\n")
	f.Add("\n", " x ", " ", "\"q", "  ", "\n\nx")
	f.Add("p", "otpauth://x", "u", " lead", "v\r", "\"a\": b")
	f.Fuzz(func(t *testing.T, pw, user, uri, name, value, notes string) {
		for typ, def := range itemTypes {
			c := Content{Attrs: map[string]string{}, Notes: notes}
			for _, a := range def.attrs {
				c.Attrs[a.json] = user
			}
			if typ == typeLogin {
				c.Password = pw
				if uri != "" {
					c.URIs = []string{uri, uri + "2"}
				}
			}
			for _, fields := range [][]Field{nil, {{name, value}, {"url", value}, {name, "2"}}} {
				c.Fields = fields
				text := renderContent(typ, c)
				got := parseContent(typ, text, hasHeader(typ, c))
				for k, v := range got.Attrs {
					if v == "" {
						delete(got.Attrs, k)
					}
				}
				want := c
				want.Attrs = map[string]string{}
				for k, v := range c.Attrs {
					if v != "" {
						want.Attrs[k] = v
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("type %d\ngot  %#v\nwant %#v\ntext %q", typ, got, want, text)
				}
			}
		}
	})
}

func TestMatchPath(t *testing.T) {
	for _, tt := range []struct {
		path, term string
		want       bool
	}{
		{"Web/GitHub", "git", true},
		{"Web/GitHub", "web", true},
		{"Web/GitHub", "g*b", true},
		{"Web/GitHub", "b/g", true},
		{"Web/GitHub", "lab", false},
		{"Web/Git[Hub", "[h", true},
	} {
		if got := matchPath(tt.path, []string{"nope", tt.term}); got != tt.want {
			t.Errorf("%s, %s: %v", tt.path, tt.term, got)
		}
	}
}

func TestAssignPaths(t *testing.T) {
	item := func(id, folder, name, user string) *Item {
		return &Item{ID: id, Folder: folder, Name: name, Content: Content{Attrs: map[string]string{"username": user}}}
	}
	items := []*Item{
		item("1", "Web", "unique", "bob"),
		item("2", "Web", "site", "alice"),
		item("3", "Web", "site", "bob"),
		item("4", "", "dup", "x"),
		item("5", "", "dup", "x"),
		item("6", "", "/", ""),
	}
	assignPaths(items)
	var got []string
	for _, it := range items {
		got = append(got, it.Path)
	}
	want := []string{"Web/site/alice", "Web/site/bob", "Web/unique", "dup/x~4", "dup/x~5", "~6"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

func (f *fakeServer) client(t *testing.T, answers ...string) *Client {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg := &Config{Server: f.URL, Email: testEmail, LockTimeout: "1m", DeviceID: newUUID()}
	if err := cfg.save(); err != nil {
		t.Fatal(err)
	}
	c := newClient(cfg)
	t.Cleanup(func() { keyringDelete(c.cacheName()) })
	c.ask = func(prompt string, _ bool) (string, error) {
		if len(answers) == 0 {
			return "", errors.New("unexpected prompt: " + prompt)
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	return c
}

func TestPinentry(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\necho OK ready\nwhile read -r l; do case $l in\n" +
		"GETPIN) echo \"$FAKE_PIN\"; echo \"$FAKE_END\";;\n*) echo OK;;\nesac; done\n"
	if err := os.WriteFile(filepath.Join(dir, "pinentry"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("DISPLAY", ":fake")
	t.Setenv("FAKE_PIN", "D a+b%25 c")
	t.Setenv("FAKE_END", "OK")
	if s, err := askPinentry("100%: "); s != "a+b% c" || err != nil {
		t.Errorf("got %q, %v", s, err)
	}
	t.Setenv("FAKE_END", "ERR 83886179 Operation cancelled <Pinentry>")
	if _, err := askPinentry("x"); err != errAborted {
		t.Errorf("got %v", err)
	}
}

func TestLogin(t *testing.T) {
	f := newFakeServer(t)
	f.totp = "123456"
	// The second factor is only asked once.
	c := f.client(t, "wrong", f.password, "123 456", f.password)
	if err := c.unlock(); err != nil {
		t.Fatal(err)
	}
	if err := c.login(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.session.UserKey, f.userKey) {
		t.Error("wrong user key")
	}

	if _, err := keyringLoad(c.cacheName()); err != nil {
		t.Skip("no usable keyring here: ", err)
	}
	// Resumed from the keyring, with an expired access token.
	f.access = "expired"
	c2 := newClient(c.cfg)
	c2.ask = func(string, bool) (string, error) { return "", errors.New("unexpected prompt") }
	if _, err := c2.openVault(); err != nil {
		t.Fatal(err)
	}
	if f.logins != 2 {
		t.Errorf("%d logins", f.logins)
	}
	// Both tokens revoked: the password is needed.
	f.access, f.refresh = "expired", "expired"
	if _, err := c2.openVault(); err == nil || !strings.Contains(err.Error(), "unexpected prompt") {
		t.Errorf("got %v", err)
	}
	if ok, err := keyringDelete(c.cacheName()); !ok || err != nil {
		t.Error("lock:", ok, err)
	}
	if _, err := keyringLoad(c.cacheName()); err == nil {
		t.Error("still unlocked")
	}
}

// decrypted returns the JSON of an item with its strings in clear, to check
// what the server holds without relying on the code under test.
func decrypted(t *testing.T, key symKey, o object) string {
	re := regexp.MustCompile(`"2\.[^"]*"`)
	return re.ReplaceAllStringFunc(string(mustJSON(o)), func(s string) string {
		b, err := key.decrypt(strings.Trim(s, `"`))
		if err != nil {
			t.Fatal(err)
		}
		return string(mustJSON("$" + string(b)))
	})
}

func TestCommands(t *testing.T) {
	f := newFakeServer(t)
	web := rawString(f.addFolder(f.userKey.encrypt([]byte("Web"))), "id")
	itemKey := randomKey()
	github := f.add(itemKey, `{"type":1,"name":"$GitHub","notes":"$some: note\n\nmore","folderId":"`+web+`","favorite":true,
		"reprompt":1,"archivedDate":"2026-01-01T00:00:00Z","passwordHistory":null,"edit":true,"viewPassword":true,
		"key":"`+f.userKey.encrypt(itemKey)+`","attachments":[{"id":"x"}],
		"login":{"username":"$alice","password":"$old","totp":null,"uri":"$https://github.com","autofillOnPageLoad":true,
			"uris":[{"uri":"$https://github.com","match":3,"uriChecksum":"$sum"}],"fido2Credentials":[{"credentialId":"$cred"}]},
		"fields":[{"type":1,"name":"$PIN","value":"$1234","linkedId":null},{"type":3,"name":"$link","value":null,"linkedId":100}]}`)
	f.add(f.orgKey, `{"type":1,"name":"$Shared","organizationId":"org1","edit":false,"login":{"password":"$orgpw"}}`)
	f.add(f.userKey, `{"type":2,"name":"$Note","notes":"$a: b\n$c","secureNote":{"type":0}}`)
	f.add(f.userKey, `{"type":1,"name":"$Trashed","deletedDate":"2026-01-01T00:00:00Z","login":{}}`)
	f.add(randomKey(), `{"type":1,"name":"$Broken","login":{}}`)

	c := f.client(t, f.password)
	if err := c.unlock(); err != nil {
		t.Fatal(err)
	}
	if _, err := keyringLoad(c.cacheName()); err != nil {
		t.Skip("no usable keyring here: ", err)
	}

	cli := func(stdin string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "PASSBW_TEST_RUN=1", "EDITOR="+os.Getenv("TEST_EDITOR"))
		cmd.Stdin = strings.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			err = errors.New(stderr.String())
		} else if !strings.Contains(stderr.String(), "1 entries could not be decrypted") {
			t.Errorf("%q: stderr %q", args, stderr.String())
		}
		return string(out), err
	}
	expect := func(want, stdin string, args ...string) {
		t.Helper()
		if got, err := cli(stdin, args...); err != nil || got != want {
			t.Errorf("%q: %v, got:\n%s\nwant:\n%s", args, err, got, want)
		}
	}
	refuse := func(want, stdin string, args ...string) {
		t.Helper()
		if _, err := cli(stdin, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v", args, err)
		}
	}
	tempDirs, _ := filepath.Glob("/dev/shm/passbw.*") // a real edit may be going on

	// edit runs "edit" with an editor that applies a sed script.
	edit := func(script, path string) {
		t.Helper()
		t.Setenv("TEST_EDITOR", "sed -i -e '"+script+"'")
		expect("", "", "edit", path)
	}

	expect("Password Store\n├── Note\n├── Shared\n└── Web\n    └── GitHub\n", "")
	expect("Web\n└── GitHub\n", "", "ls", "Web/")
	expect("Note\nShared\nWeb/GitHub\n", "", "ls", "--flat")
	expect("Search Terms: GIT,zz\n└── Web\n    └── GitHub\n", "", "find", "GIT", "zz")
	const shown = "old\nusername: alice\nurl: https://github.com\nPIN: 1234\n\nsome: note\n\nmore\n"
	expect(shown, "", "show", "Web/GitHub")
	expect(shown, "", "Web/GitHub")
	expect("orgpw\n", "", "show", "Shared")
	expect("a: b\n$c\n", "", "show", "Note")
	expect("Web/GitHub:\nusername: alice\n", "", "grep", "-i", "ALICE")
	refuse("Web/Nope is not in the password store", "", "show", "Web/Nope")
	refuse("Web/GitHub has no nope", "", "show", "-cnope", "Web/GitHub")
	refuse("at line 99", "", "show", "-c99", "Web/GitHub")
	refuse("invalid option -x", "", "show", "-x")
	refuse("read-only", "", "edit", "Shared")
	refuse("password unchanged", "", func() []string {
		t.Setenv("TEST_EDITOR", "true")
		return []string{"edit", "Web/GitHub"}
	}()...)

	// An edit changes what it should, and nothing else.
	before := decrypted(t, itemKey, object{"c": mustJSON(without(github, "key"))})
	edit(`1s/.*/new/; s/PIN: .*/PIN: 5678/; s/more/less/`, "Web/GitHub")
	after := f.cipher(rawString(github, "id"))
	var history []map[string]string
	if err := json.Unmarshal(after["passwordHistory"], &history); err != nil || len(history) != 1 || history[0]["lastUsedDate"] == "" {
		t.Fatalf("history %s, %v", after["passwordHistory"], err)
	}
	if old, _ := itemKey.decrypt(history[0]["password"]); string(old) != "old" {
		t.Errorf("history has %q", old)
	}
	login, _ := rawObject(after["login"])
	if rawString(login, "passwordRevisionDate") == "" {
		t.Error("no passwordRevisionDate")
	}
	delete(login, "passwordRevisionDate")
	login["uri"] = mustJSON(itemKey.encrypt([]byte("https://github.com"))) // the server adds it back
	got := without(after, "key")
	got["login"], got["passwordHistory"] = mustJSON(login), null
	for _, p := range []string{"revisionDate", "secureNote", "card", "identity", "sshKey", "organizationId"} {
		delete(got, p)
	}
	gotJSON := normalize(decrypted(t, itemKey, object{"c": mustJSON(got)}))
	want := normalize(strings.NewReplacer(`"$old"`, `"$new"`, `$1234`, `$5678`, `more`, `less`,
		`"revisionDate":"2026-01-02T03:04:05.000000Z",`, "").Replace(before))
	if gotJSON != want {
		t.Errorf("got  %s\nwant %s", gotJSON, want)
	}

	edit("$a added", "Note")
	expect("a: b\n$c\nadded\n", "", "show", "Note")

	expect("", "pw1\n", "insert", "New/Sub/site")
	expect("pw1\n", "", "show", "New/Sub/site")
	expect("", "pw2\nuser: bob\n\nhi\n", "insert", "-m", "New/Sub/site")
	expect("", "pw3\n", "insert", "-f", "New/Sub/site")
	expect("pw3\nusername: bob\n\nhi\n", "", "show", "New/Sub/site")
	out, err := cli("", "generate", "-n", "New/Sub/site", "40")
	if err != nil || !regexp.MustCompile(`\n[A-Za-z0-9]{40}\n$`).MatchString(out) {
		t.Errorf("generate: %q %v", out, err)
	}

	t.Setenv("TEST_EDITOR", `printf "ed\nusername: eve\n" >`)
	expect("", "", "edit", "Web/edited")
	expect("ed\nusername: eve\n", "", "show", "Web/edited")
	if len(f.folders) != 2 {
		t.Errorf("%d folders", len(f.folders))
	}

	refuse("already exists", "", "mv", "Web/edited", "Note")
	expect("renamed 'Web/edited' -> 'New/Sub/edited'\n", "", "mv", "Web/edited", "New/Sub")
	expect("renamed 'New/Sub/edited' -> 'top'\n", "", "mv", "New/Sub/edited", "top")
	expect("ed\nusername: eve\n", "", "top")
	expect("moved 'top' to the trash\n", "", "rm", "-f", "top")
	refuse("top is not in the password store", "", "top")

	// Two items of the same name.
	f.add(f.userKey, `{"type":1,"name":"$twin","login":{"username":"$a","password":"$1"}}`)
	f.add(f.userKey, `{"type":1,"name":"$twin","login":{"username":"$b","password":"$2"}}`)
	expect("twin\n├── a\n└── b\n", "", "twin")
	expect("2\nusername: b\n", "", "twin/b")
	refuse("several items named twin", "x\n", "insert", "twin")

	// Changed elsewhere during the edit.
	v, err := c.openVault()
	if err != nil {
		t.Fatal(err)
	}
	stale := v.find("Web/GitHub")
	edit("1s/.*/newer/", "Web/GitHub")
	if err := v.setPassword(stale, "", "lost"); err == nil || !strings.Contains(err.Error(), "out of date") {
		t.Errorf("conflict: %v", err)
	}

	if left, _ := filepath.Glob("/dev/shm/passbw.*"); !reflect.DeepEqual(left, tempDirs) {
		t.Errorf("left behind: %q", left)
	}
	cmd := exec.Command(os.Args[0], "lock")
	cmd.Env = append(os.Environ(), "PASSBW_TEST_RUN=1")
	if err := cmd.Run(); err != nil {
		t.Error(err)
	}
	if _, err := keyringLoad(c.cacheName()); err == nil {
		t.Error("still unlocked after lock")
	}
}

func without(o object, keys ...string) object {
	out := object{}
	for k, v := range o {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

func normalize(s string) string {
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		panic(err)
	}
	return string(mustJSON(v))
}
