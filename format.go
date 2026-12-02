package main

import (
	"slices"
	"strconv"
	"strings"
)

// An item is presented as a pass file would be:
//
//	password
//	username: alice
//	url: https://example.com
//	totp: otpauth://...
//	custom field: value
//
//	notes, verbatim
//
// The password line only exists for logins. A value with line breaks is
// written "key: |" followed by its lines, indented by two spaces. The name of
// a custom field is quoted when it would be mistaken for something else.
// parseContent(renderContent(x)) must always give x back, since anything lost
// on the way would be lost from the vault by "edit".

const (
	typeLogin      = 1
	typeSecureNote = 2
	typeCard       = 3
	typeIdentity   = 4
	typeSSHKey     = 5
)

type Field struct{ Name, Value string }

// Content is the decrypted, editable part of an item.
type Content struct {
	Password string            // logins only
	Attrs    map[string]string // by JSON name in the type's own object
	URIs     []string          // logins only
	Fields   []Field
	Notes    string
}

type attr struct {
	json, label string
	aliases     []string
}

type itemType struct {
	json  string // name of the type's own object
	attrs []attr
}

var itemTypes = map[int]itemType{
	typeLogin: {"login", []attr{
		{"username", "username", []string{"user", "login"}},
		{"totp", "totp", []string{"otp"}},
	}},
	typeSecureNote: {"secureNote", nil},
	typeCard: {"card", []attr{
		{"number", "number", nil},
		{"cardholderName", "cardholder", nil},
		{"brand", "brand", nil},
		{"expMonth", "expiry month", nil},
		{"expYear", "expiry year", nil},
		{"code", "code", nil},
	}},
	typeIdentity: {"identity", []attr{
		{"title", "title", nil},
		{"firstName", "first name", nil},
		{"middleName", "middle name", nil},
		{"lastName", "last name", nil},
		{"username", "username", nil},
		{"company", "company", nil},
		{"email", "email", nil},
		{"phone", "phone", nil},
		{"address1", "address 1", nil},
		{"address2", "address 2", nil},
		{"address3", "address 3", nil},
		{"city", "city", nil},
		{"state", "state", nil},
		{"postalCode", "postal code", nil},
		{"country", "country", nil},
		{"ssn", "ssn", nil},
		{"passportNumber", "passport", nil},
		{"licenseNumber", "license", nil},
	}},
	typeSSHKey: {"sshKey", []attr{
		{"privateKey", "private key", nil},
		{"publicKey", "public key", nil},
		{"keyFingerprint", "fingerprint", nil},
	}},
}

var urlLabels = []string{"url", "uri", "website"}

// lookupAttr returns the JSON name of the attribute a label designates.
func lookupAttr(typ int, label string) (string, bool) {
	label = strings.ToLower(label)
	for _, a := range itemTypes[typ].attrs {
		if a.label == label || slices.Contains(a.aliases, label) {
			return a.json, true
		}
	}
	return "", false
}

func isURLLabel(typ int, label string) bool {
	return typ == typeLogin && slices.Contains(urlLabels, strings.ToLower(label))
}

// value returns what "name: value" shows for an item, "" if there is none.
func (it *Item) value(name string) string {
	if json, ok := lookupAttr(it.Type, name); ok && it.Content.Attrs[json] != "" {
		return it.Content.Attrs[json]
	}
	if isURLLabel(it.Type, name) && len(it.Content.URIs) > 0 {
		return it.Content.URIs[0]
	}
	if it.Type == typeLogin && strings.EqualFold(name, "password") && it.Content.Password != "" {
		return it.Content.Password
	}
	for _, f := range it.Content.Fields {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// hasHeader tells whether the text starts with "key: value" lines. A plain
// secure note doesn't, so that it can contain anything.
func hasHeader(typ int, c Content) bool {
	return typ != typeSecureNote || len(c.Fields) > 0
}

func renderContent(typ int, c Content) string {
	if !hasHeader(typ, c) {
		return c.Notes + "\n"
	}
	var b strings.Builder
	line := func(key, value string) {
		if value == "|" || strings.Contains(value, "\n") {
			value = "|\n  " + strings.ReplaceAll(value, "\n", "\n  ")
		}
		b.WriteString(key + ": " + value + "\n")
	}
	if typ == typeLogin {
		b.WriteString(escapePassword(c.Password) + "\n")
	}
	for i, a := range itemTypes[typ].attrs {
		if v := c.Attrs[a.json]; v != "" {
			line(a.label, v)
		}
		if typ == typeLogin && i == 0 {
			for _, u := range c.URIs {
				line("url", u)
			}
		}
	}
	for _, f := range c.Fields {
		name := f.Name
		if _, known := lookupAttr(typ, name); known || isURLLabel(typ, name) || !plainName(name) {
			name = strconv.Quote(name)
		}
		line(name, f.Value)
	}
	if c.Notes != "" {
		b.WriteString("\n" + c.Notes + "\n")
	}
	return b.String()
}

// plainName tells whether a field name can be written without quotes.
func plainName(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && s[0] != '"' && !strings.ContainsAny(s, ":\n\r")
}

// Nearly no password needs this: it is for the ones with line breaks.
const escapedPassword = "quoted-password: "

func escapePassword(p string) string {
	if strings.Contains(p, "\n") || strings.HasPrefix(p, escapedPassword) {
		return escapedPassword + strconv.Quote(p)
	}
	return p
}

func unescapePassword(p string) string {
	if q, ok := strings.CutPrefix(p, escapedPassword); ok {
		if u, err := strconv.Unquote(q); err == nil {
			return u
		}
	}
	return p
}

// parseContent never fails: the first line which isn't "key: value" starts the
// notes. header is hasHeader of the content being edited.
func parseContent(typ int, text string, header bool) Content {
	text = strings.TrimSuffix(text, "\n")
	c := Content{Attrs: map[string]string{}}
	if !header {
		c.Notes = text
		return c
	}
	var lines []string
	if text != "" {
		lines = strings.Split(text, "\n")
	}
	if typ == typeLogin && len(lines) > 0 {
		c.Password = unescapePassword(lines[0])
		lines = lines[1:]
	}
	for len(lines) > 0 {
		if lines[0] == "" {
			lines = lines[1:]
			break
		}
		if typ == typeLogin && strings.HasPrefix(lines[0], "otpauth://") && c.Attrs["totp"] == "" {
			c.Attrs["totp"] = lines[0] // the way pass-otp stores it
			lines = lines[1:]
			continue
		}
		name, quoted, value, ok := splitLine(lines[0])
		if !ok {
			break
		}
		lines = lines[1:]
		if value == "|" {
			var block []string
			for len(lines) > 0 && strings.HasPrefix(lines[0], "  ") {
				block = append(block, lines[0][2:])
				lines = lines[1:]
			}
			if block != nil {
				value = strings.Join(block, "\n")
			}
		}
		json, known := lookupAttr(typ, name)
		switch {
		case !quoted && isURLLabel(typ, name):
			if value != "" {
				c.URIs = append(c.URIs, value)
			}
		case !quoted && known && c.Attrs[json] == "":
			c.Attrs[json] = value
		default:
			c.Fields = append(c.Fields, Field{name, value})
		}
	}
	c.Notes = strings.Join(lines, "\n")
	return c
}

func splitLine(s string) (name string, quoted bool, value string, ok bool) {
	if q, err := strconv.QuotedPrefix(s); err == nil && s[0] == '"' {
		name, _ = strconv.Unquote(q)
		quoted = true
		s = s[len(q):]
		if !strings.HasPrefix(s, ":") {
			return "", false, "", false
		}
	} else {
		name, _, ok = strings.Cut(s, ":")
		if !ok || !plainName(name) {
			return "", false, "", false
		}
		s = s[len(name):]
	}
	// "https://..." is not a key and its value.
	if s != ":" && !strings.HasPrefix(s, ": ") {
		return "", false, "", false
	}
	return name, quoted, strings.TrimPrefix(s[1:], " "), true
}
