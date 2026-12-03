// passbw is a command line client for Bitwarden servers, Vaultwarden to begin
// with, which behaves like pass, the standard unix password manager.
package main

import (
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const (
	program = "passbw"
	version = "0.1.0"
)

var errAborted = errors.New("aborted")

//go:embed completion.bash
var bashCompletion string

//go:embed completion.zsh
var zshCompletion string

const usage = `Usage:
    passbw [ls] [--flat,-f] [subfolder]
        List passwords, as a tree or with one full name per line.
    passbw find pass-names...
        List passwords that match pass-names.
    passbw [show] [--clip[=line],-c[line]] [--qrcode[=line],-q[line]] pass-name
        Show existing password and optionally put it on the clipboard.
        A line is given by its number or its name, as in -c2 or -cusername.
        If put on the clipboard, it will be cleared in 45 seconds.
    passbw grep [-i] search-string
        Search for a regular expression inside of all items.
    passbw insert [--echo,-e | --multiline,-m] [--force,-f] pass-name
        Insert new password, or replace the one of an existing item. With
        --multiline, the whole content is read, and replaced.
    passbw edit pass-name
        Insert a new password or edit an existing item using ${EDITOR:-vi}.
    passbw generate [--no-symbols,-n] [--clip,-c] [--in-place,-i | --force,-f] pass-name [pass-length]
        Generate a new password of pass-length (or 25 if unspecified).
        An existing item only gets its password replaced.
    passbw rm [--force,-f] pass-name
        Move an item to the trash.
    passbw mv old-path new-path
        Rename an item or move it to another folder.
    passbw login
        Set the server and the account to use.
    passbw lock
        Forget the unlocked session.
    passbw completion [bash|zsh]
        Print the completion script of a shell, bash by default.
    passbw help
        Show this text.
    passbw version
        Show version information.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if err != errAborted {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return cmdShow(nil)
	}
	switch args[0] {
	case "ls", "list", "show":
		return cmdShow(args[1:])
	case "find", "search":
		return cmdFind(args[1:])
	case "grep":
		return cmdGrep(args[1:])
	case "insert", "add":
		return cmdInsert(args[1:])
	case "edit":
		return cmdEdit(args[1:])
	case "generate":
		return cmdGenerate(args[1:])
	case "rm", "remove", "delete":
		return cmdRemove(args[1:])
	case "mv", "rename":
		return cmdMove(args[1:])
	case "login":
		return cmdLogin(args[1:])
	case "lock":
		return cmdLock(args[1:])
	case "help", "--help", "-h":
		fmt.Print(usage)
	case "version", "--version":
		fmt.Println(program, version)
	case "completion":
		return cmdCompletion(args[1:])
	case "__complete":
		return cmdComplete()
	case clearClipboardCommand:
		return cmdClearClipboard()
	default:
		return cmdShow(args)
	}
	return nil
}

// option is a command line flag. It can take a value only if it's attached,
// as in -c2 or --clip=2.
type option struct {
	short byte
	long  string
	value bool
}

// parseOptions returns the options found by their long name, and what remains.
func parseOptions(args []string, options ...option) (map[string]string, []string, error) {
	found := map[string]string{}
	var rest []string
next:
	for i, a := range args {
		if a == "--" {
			return found, append(rest, args[i+1:]...), nil
		}
		if len(a) < 2 || a[0] != '-' {
			rest = append(rest, a)
			continue
		}
		if long, ok := strings.CutPrefix(a, "--"); ok {
			long, value, hasValue := strings.Cut(long, "=")
			for _, o := range options {
				if o.long == long && (o.value || !hasValue) {
					found[long] = value
					continue next
				}
			}
			return nil, nil, fmt.Errorf("invalid option %s", a)
		}
	letters:
		for j := 1; j < len(a); j++ {
			for _, o := range options {
				if o.short != a[j] {
					continue
				}
				if o.value {
					found[o.long] = a[j+1:]
					continue next
				}
				found[o.long] = ""
				continue letters
			}
			return nil, nil, fmt.Errorf("invalid option -%c", a[j])
		}
	}
	return found, rest, nil
}

func has(opts map[string]string, name string) bool {
	_, ok := opts[name]
	return ok
}

// usageError reports err, if any, followed by the syntax of the command.
func usageError(err error, syntax string) error {
	msg := "Usage: " + program + " " + syntax
	if err != nil {
		msg = err.Error() + "\n" + msg
	}
	return errors.New(msg)
}

func envNumber(name string, def int) (int, error) {
	s := os.Getenv(name)
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive number", name)
	}
	return n, nil
}

func openVault() (*Vault, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	v, err := newClient(cfg).openVault()
	if err != nil {
		return nil, err
	}
	if n := len(v.Skipped); n > 0 {
		fmt.Fprintf(os.Stderr, "Warning: %d entries could not be decrypted (%v)\n", n, v.Skipped[0])
	}
	return v, nil
}

func notFound(path string) error {
	return fmt.Errorf("%s is not in the password store", printable(path))
}

func cmdShow(args []string) error {
	opts, rest, err := parseOptions(args, option{'c', "clip", true}, option{'q', "qrcode", true}, option{'f', "flat", false})
	toClip, toQR := has(opts, "clip"), has(opts, "qrcode")
	if err != nil || len(rest) > 1 || toClip && toQR {
		return usageError(err, "show [--clip[=line],-c[line]] [--qrcode[=line],-q[line]] [pass-name]")
	}
	path := ""
	if len(rest) == 1 {
		path = rest[0]
	}
	what := opts["clip"] + opts["qrcode"]
	if what == "" {
		what = "1"
	}

	v, err := openVault()
	if err != nil {
		return err
	}
	if has(opts, "flat") {
		for _, it := range v.under(path) {
			fmt.Println(printable(it.Path))
		}
		return nil
	}
	it := v.find(path)
	if it == nil || strings.HasSuffix(path, "/") {
		return list(v, path)
	}
	if !toClip && !toQR {
		fmt.Print(it.render())
		return nil
	}
	value, name := "", it.Path
	if n, err := strconv.Atoi(what); err == nil {
		if lines := strings.Split(it.render(), "\n"); n >= 1 && n <= len(lines) {
			value = lines[n-1]
		}
		if value == "" {
			return fmt.Errorf("there is no password to put on the clipboard at line %d", n)
		}
	} else {
		if value = it.value(what); value == "" {
			return fmt.Errorf("%s has no %s", printable(it.Path), printable(what))
		}
		name = what + " of " + it.Path
	}
	if toClip {
		return clip(value, name)
	}
	return qrcode(value)
}

func list(v *Vault, path string) error {
	items := v.under(path)
	title := cleanPath(path)
	if title == "" {
		if len(items) == 0 {
			return errors.New("password store is empty")
		}
		title = "Password Store"
	} else if len(items) == 0 {
		return notFound(path)
	}
	fmt.Println(printable(title))
	printTree(os.Stdout, items, path)
	return nil
}

func qrcode(s string) error {
	cmd := exec.Command("qrencode", "-t", "utf8")
	cmd.Stdin = strings.NewReader(s)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func cmdFind(args []string) error {
	_, terms, err := parseOptions(args)
	if err != nil || len(terms) == 0 {
		return usageError(err, "find pass-names...")
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	var found []*Item
	for _, it := range v.Items {
		if matchPath(it.Path, terms) {
			found = append(found, it)
		}
	}
	fmt.Println("Search Terms: " + strings.Join(terms, ","))
	printTree(os.Stdout, found, "")
	return nil
}

func cmdGrep(args []string) error {
	opts, rest, err := parseOptions(args, option{'i', "ignore-case", false})
	if err != nil || len(rest) != 1 {
		return usageError(err, "grep [-i] search-string")
	}
	expr := rest[0]
	if has(opts, "ignore-case") {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return err
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	for _, it := range v.Items {
		titled := false
		for _, line := range strings.Split(strings.TrimSuffix(it.render(), "\n"), "\n") {
			if !re.MatchString(line) {
				continue
			}
			if !titled {
				fmt.Println(style("1;34", printable(it.Path)) + ":")
				titled = true
			}
			fmt.Println(re.ReplaceAllStringFunc(line, func(m string) string { return style("1;31", m) }))
		}
	}
	return nil
}

// target finds the item at a path given for writing, nil if there is none.
func (v *Vault) target(path string) (*Item, error) {
	if cleanPath(path) == "" || strings.HasSuffix(path, "/") {
		return nil, errors.New("a pass-name can neither be empty nor end with a slash")
	}
	it := v.find(path)
	if it != nil {
		return it, it.checkWritable()
	}
	// Several items of the same name make a directory, which is confusing
	// enough not to add another one.
	for _, other := range v.under(path) {
		if joinPath(other.Folder, other.Name) == cleanPath(path) {
			return nil, fmt.Errorf("there are several items named %s, use one of those which \"%s ls\" shows", printable(path), program)
		}
	}
	return nil, nil
}

// setPassword creates an item or only changes the password of an existing one.
func (v *Vault) setPassword(it *Item, path, password string) error {
	if it == nil {
		return v.create(path, Content{Password: password})
	}
	if it.Type != typeLogin {
		return fmt.Errorf("%s is not a login and has no password", printable(it.Path))
	}
	c := it.Content
	c.Password = password
	return v.update(it, c)
}

func cmdInsert(args []string) error {
	opts, rest, err := parseOptions(args, option{'e', "echo", false}, option{'m', "multiline", false}, option{'f', "force", false})
	echo, multiline := has(opts, "echo"), has(opts, "multiline")
	if err != nil || len(rest) != 1 || echo && multiline {
		return usageError(err, "insert [--echo,-e | --multiline,-m] [--force,-f] pass-name")
	}
	path := rest[0]
	v, err := openVault()
	if err != nil {
		return err
	}
	it, err := v.target(path)
	if err != nil {
		return err
	}
	if it != nil && !has(opts, "force") {
		if err := yesno(fmt.Sprintf("An entry already exists for %s. Overwrite it?", path)); err != nil {
			return err
		}
	}

	if multiline {
		if isTTY(os.Stdin) {
			fmt.Printf("Enter contents of %s and press Ctrl+D when finished:\n\n", printable(path))
		}
		text, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(text)) == "" {
			return errors.New("nothing to insert")
		}
		return v.setText(it, path, string(text))
	}

	var password string
	switch {
	case !isTTY(os.Stdin):
		password, err = readLine(os.Stdin)
	case echo:
		password, err = askTTY(fmt.Sprintf("Enter password for %s: ", path), true)
	default:
		password, err = askTTY(fmt.Sprintf("Enter password for %s: ", path), false)
		if err != nil {
			break
		}
		var again string
		again, err = askTTY(fmt.Sprintf("Retype password for %s: ", path), false)
		if err == nil && again != password {
			err = errors.New("the entered passwords do not match")
		}
	}
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("the password is empty")
	}
	return v.setPassword(it, path, password)
}

// setText creates an item or replaces the content of an existing one.
func (v *Vault) setText(it *Item, path, text string) error {
	if it == nil {
		return v.create(path, parseContent(typeLogin, text, true))
	}
	return v.update(it, parseContent(it.Type, text, hasHeader(it.Type, it.Content)))
}

func cmdEdit(args []string) error {
	_, rest, err := parseOptions(args)
	if err != nil || len(rest) != 1 {
		return usageError(err, "edit pass-name")
	}
	path := rest[0]
	v, err := openVault()
	if err != nil {
		return err
	}
	it, err := v.target(path)
	if err != nil {
		return err
	}
	text := ""
	if it != nil {
		text = it.render()
	}
	return editText(path, text, func(edited string) error { return v.setText(it, path, edited) })
}

func generatePassword(length int, symbols bool) (string, error) {
	var set []byte
	for c := byte('!'); c <= '~'; c++ {
		alnum := c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if symbols || alnum {
			set = append(set, c)
		}
	}
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return "", err
		}
		out[i] = set[n.Int64()]
	}
	return string(out), nil
}

func cmdGenerate(args []string) error {
	opts, rest, err := parseOptions(args, option{'n', "no-symbols", false}, option{'c', "clip", false},
		option{'i', "in-place", false}, option{'f', "force", false})
	inPlace, force := has(opts, "in-place"), has(opts, "force")
	if err != nil || len(rest) < 1 || len(rest) > 2 || inPlace && force {
		return usageError(err, "generate [--no-symbols,-n] [--clip,-c] [--in-place,-i | --force,-f] pass-name [pass-length]")
	}
	path := rest[0]
	length, err := envNumber("PASSWORD_STORE_GENERATED_LENGTH", 25)
	if err != nil {
		return err
	}
	if len(rest) == 2 {
		if length, err = strconv.Atoi(rest[1]); err != nil || length < 1 || length > 1000 {
			return fmt.Errorf("pass-length \"%s\" must be a number between 1 and 1000", rest[1])
		}
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	it, err := v.target(path)
	if err != nil {
		return err
	}
	if it != nil && !inPlace && !force {
		if err := yesno(fmt.Sprintf("An entry already exists for %s. Overwrite its password?", path)); err != nil {
			return err
		}
	}
	password, err := generatePassword(length, !has(opts, "no-symbols"))
	if err != nil {
		return err
	}
	if err := v.setPassword(it, path, password); err != nil {
		return err
	}
	if has(opts, "clip") {
		return clip(password, path)
	}
	fmt.Printf("%s\n%s\n", style("1", "The generated password for "+printable(path)+" is:"), style("1;93", password))
	return nil
}

func cmdRemove(args []string) error {
	opts, rest, err := parseOptions(args, option{'f', "force", false})
	if err != nil || len(rest) != 1 {
		return usageError(err, "rm [--force,-f] pass-name")
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	it := v.find(rest[0])
	if it == nil {
		if len(v.under(rest[0])) > 0 {
			return fmt.Errorf("%s is a directory, only single items can be removed", printable(rest[0]))
		}
		return notFound(rest[0])
	}
	if !has(opts, "force") {
		if err := yesno(fmt.Sprintf("Are you sure you would like to delete %s?", it.Path)); err != nil {
			return err
		}
	}
	if err := v.trash(it); err != nil {
		return err
	}
	fmt.Printf("moved '%s' to the trash\n", printable(it.Path))
	return nil
}

func cmdMove(args []string) error {
	_, rest, err := parseOptions(args)
	if err != nil || len(rest) != 2 {
		return usageError(err, "mv old-path new-path")
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	it := v.find(rest[0])
	if it == nil {
		if len(v.under(rest[0])) > 0 {
			return fmt.Errorf("%s is a directory, only single items can be moved", printable(rest[0]))
		}
		return notFound(rest[0])
	}
	// Into a directory, like mv(1).
	to := rest[1]
	if _, isFolder := v.folders[cleanPath(to)]; isFolder || strings.HasSuffix(to, "/") || len(v.under(to)) > 0 {
		to = joinPath(to, it.Name)
	}
	to = cleanPath(to)
	if v.find(to) != nil {
		return fmt.Errorf("%s already exists", printable(to))
	}
	if err := v.move(it, to); err != nil {
		return err
	}
	fmt.Printf("renamed '%s' -> '%s'\n", printable(it.Path), printable(to))
	return nil
}

func cmdLogin(args []string) error {
	if len(args) > 0 {
		return usageError(nil, "login")
	}
	cfg, err := loadConfig()
	if err != nil {
		cfg = &Config{LockTimeout: defaultLockTimeout.String(), DeviceID: newUUID()}
		if path, perr := configPath(); perr != nil {
			return perr
		} else if _, serr := os.Stat(path); serr == nil {
			return err // don't overwrite a file which only needs a fix
		}
	}
	ask := func(label, current string) (string, error) {
		if current != "" {
			label += " [" + current + "]"
		}
		s, err := askTTY(label+": ", true)
		if s = strings.TrimSpace(s); s == "" {
			s = current
		}
		return s, err
	}
	server, err := ask("Server URL", cfg.Server)
	if err != nil {
		return err
	}
	if server, err = normalizeServer(server); err != nil {
		return err
	}
	if strings.HasPrefix(server, "http://") {
		fmt.Fprintln(os.Stderr, "Warning: without https, anyone on the way can capture your credentials.")
	}
	email, err := ask("Email", cfg.Email)
	if err != nil {
		return err
	}
	if email == "" {
		return errors.New("email is missing")
	}
	if server != cfg.Server || email != cfg.Email {
		cfg.TwoFactorToken = ""
	}
	cfg.Server, cfg.Email = server, email
	if err := newClient(cfg).login(); err != nil {
		return err
	}
	if err := cfg.save(); err != nil {
		return err
	}
	fmt.Println("Logged in.")
	return nil
}

func cmdLock(args []string) error {
	if len(args) > 0 {
		return usageError(nil, "lock")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	_, err = keyringDelete(newClient(cfg).cacheName())
	return err
}

func cmdCompletion(args []string) error {
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "bash":
		fmt.Print(bashCompletion)
	case len(args) == 1 && args[0] == "zsh":
		fmt.Print(zshCompletion)
	default:
		return usageError(nil, "completion [bash|zsh]")
	}
	return nil
}

// cmdComplete lists all the names for shell completion, provided that the
// vault is unlocked: this is no place for a password prompt.
func cmdComplete() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	c.ask = func(string, bool) (string, error) { return "", errAborted }
	v, err := c.openVault()
	if err != nil {
		return err
	}
	for _, it := range v.Items {
		fmt.Println(printable(it.Path))
	}
	return nil
}
