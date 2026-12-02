package main

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type object = map[string]json.RawMessage

// Item is a decrypted vault item.
type Item struct {
	ID       string
	Type     int
	Name     string
	Folder   string // "" for none
	Path     string // unique name within the vault, see assignPaths
	ReadOnly bool
	Content  Content

	raw object // as the server sent it
	key symKey
}

type Vault struct {
	client  *Client
	userID  string
	Items   []*Item
	folders map[string]string // ID by path
	Skipped []error           // items which could not be decrypted
}

type syncResponse struct {
	Profile struct {
		ID            string
		PrivateKey    string
		Organizations []struct{ ID, Key string }
	}
	Folders []struct{ ID, Name string }
	Ciphers []object
}

func (c *Client) openVault() (*Vault, error) {
	if err := c.unlock(); err != nil {
		return nil, err
	}
	var s syncResponse
	if err := c.call("GET", "/api/sync?excludeDomains=true", nil, &s); err != nil {
		return nil, err
	}
	return decryptVault(c, &s)
}

func decryptVault(c *Client, s *syncResponse) (*Vault, error) {
	v := &Vault{client: c, userID: s.Profile.ID, folders: map[string]string{}}
	userKey := c.session.UserKey

	orgKeys := map[string]symKey{}
	if len(s.Profile.Organizations) > 0 {
		priv, err := decryptPrivateKey(userKey, s.Profile.PrivateKey)
		if err != nil {
			v.Skipped = append(v.Skipped, fmt.Errorf("account private key: %w", err))
		} else {
			for _, o := range s.Profile.Organizations {
				if k, err := unwrapOrgKey(priv, o.Key); err == nil {
					orgKeys[o.ID] = k
				}
			}
		}
	}

	folderNames := map[string]string{}
	for _, f := range s.Folders {
		name, err := userKey.decrypt(f.Name)
		if err != nil {
			v.Skipped = append(v.Skipped, fmt.Errorf("folder %s: %w", f.ID, err))
			continue
		}
		path := cleanPath(string(name))
		folderNames[f.ID] = path
		if _, dup := v.folders[path]; !dup && path != "" {
			v.folders[path] = f.ID
		}
	}

	for _, raw := range s.Ciphers {
		id := rawString(raw, "id")
		if id == "" {
			return nil, errors.New("unexpected sync format, the server is probably too old")
		}
		if rawString(raw, "deletedDate") != "" {
			continue
		}
		key := userKey
		if org := rawString(raw, "organizationId"); org != "" {
			key = orgKeys[org]
		}
		it, err := decryptItem(raw, key)
		if err != nil {
			v.Skipped = append(v.Skipped, fmt.Errorf("item %s: %w", id, err))
			continue
		}
		it.Folder = folderNames[rawString(raw, "folderId")]
		v.Items = append(v.Items, it)
	}
	assignPaths(v.Items)
	return v, nil
}

func decryptPrivateKey(k symKey, s string) (*rsa.PrivateKey, error) {
	der, err := k.decrypt(s)
	if err != nil {
		return nil, err
	}
	return parsePrivateKey(der)
}

// rawString returns "" for null, missing and non-string values.
func rawString(o object, key string) string {
	var s string
	_ = json.Unmarshal(o[key], &s)
	return s
}

func decryptItem(raw object, key symKey) (*Item, error) {
	if key == nil {
		return nil, errors.New("organization key not available")
	}
	it := &Item{ID: rawString(raw, "id"), raw: raw, key: key}
	if err := json.Unmarshal(raw["type"], &it.Type); err != nil {
		return nil, err
	}
	if k := rawString(raw, "key"); k != "" {
		var err error
		if it.key, err = key.unwrapKey(k); err != nil {
			return nil, err
		}
	}

	// The first error is kept, the caller gives up on the item.
	var firstErr error
	dec := func(o object, name string) string {
		s := rawString(o, name)
		if s == "" {
			return ""
		}
		b, err := it.key.decrypt(s)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", name, err)
		}
		return string(b)
	}

	if rawString(raw, "name") == "" {
		return nil, errors.New("unsupported item format")
	}
	it.Name = dec(raw, "name")
	it.Content.Notes = dec(raw, "notes")

	// An organization can withhold passwords, or forbid changes.
	hidden := string(raw["viewPassword"]) == "false"
	typ, known := itemTypes[it.Type]
	it.ReadOnly = string(raw["edit"]) == "false" || hidden || !known

	data, err := rawObject(raw[typ.json])
	if err != nil {
		return nil, err
	}
	it.Content.Attrs = map[string]string{}
	for _, a := range typ.attrs {
		if !hidden || a.json == "username" {
			it.Content.Attrs[a.json] = dec(data, a.json)
		}
	}
	if it.Type == typeLogin {
		if !hidden {
			it.Content.Password = dec(data, "password")
		}
		uris, err := rawList(data["uris"])
		if err != nil {
			return nil, err
		}
		for _, u := range uris {
			if s := dec(u, "uri"); s != "" {
				it.Content.URIs = append(it.Content.URIs, s)
			}
		}
	}
	fields, err := rawList(raw["fields"])
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if isLinkedField(f) || hidden && string(f["type"]) == "1" {
			continue
		}
		it.Content.Fields = append(it.Content.Fields, Field{dec(f, "name"), dec(f, "value")})
	}
	return it, firstErr
}

// isLinkedField reports a field which only points at another one. There is
// nothing to show, they are carried along untouched.
func isLinkedField(f object) bool { return string(f["type"]) == "3" }

func rawObject(m json.RawMessage) (o object, err error) {
	if len(m) > 0 {
		err = json.Unmarshal(m, &o)
	}
	if o == nil {
		o = object{}
	}
	return o, err
}

func rawList(m json.RawMessage) (l []object, err error) {
	if len(m) > 0 {
		err = json.Unmarshal(m, &l)
	}
	return l, err
}

func (it *Item) render() string { return renderContent(it.Type, it.Content) }

// cleanPath drops empty path components.
func cleanPath(p string) string {
	return strings.Join(strings.FieldsFunc(p, func(r rune) bool { return r == '/' }), "/")
}

func joinPath(dir, name string) string { return cleanPath(dir + "/" + name) }

// splitPath returns the folder and the name that a new item at path gets.
func splitPath(path string) (folder, name string) {
	path = cleanPath(path)
	i := strings.LastIndexByte(path, '/')
	return path[:max(i, 0)], path[i+1:]
}

// assignPaths names items folder/name. Bitwarden allows several items with the
// same name, these become folder/name/username, with a piece of their ID when
// that isn't enough.
func assignPaths(items []*Item) {
	byPath := func() map[string][]*Item {
		m := map[string][]*Item{}
		for _, it := range items {
			m[it.Path] = append(m[it.Path], it)
		}
		return m
	}
	for _, it := range items {
		it.Path = joinPath(it.Folder, it.Name)
	}
	for path, same := range byPath() {
		if len(same) > 1 || path == "" {
			for _, it := range same {
				it.Path = joinPath(path, it.Content.Attrs["username"])
			}
		}
	}
	for path, same := range byPath() {
		if len(same) > 1 || path == "" {
			for _, it := range same {
				it.Path = path + "~" + it.ID[:min(8, len(it.ID))]
			}
		}
	}
	slices.SortFunc(items, func(a, b *Item) int { return strings.Compare(a.Path, b.Path) })
}

func (v *Vault) find(path string) *Item {
	path = cleanPath(path)
	for _, it := range v.Items {
		if it.Path == path {
			return it
		}
	}
	return nil
}

// under returns the items below a directory, all of them for "".
func (v *Vault) under(dir string) []*Item {
	dir = cleanPath(dir)
	if dir == "" {
		return v.Items
	}
	var out []*Item
	for _, it := range v.Items {
		if strings.HasPrefix(it.Path, dir+"/") {
			out = append(out, it)
		}
	}
	return out
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

var null = json.RawMessage("null")

// encryptString stores empty values as null, like the official clients.
func encryptString(k symKey, s string) json.RawMessage {
	if s == "" {
		return null
	}
	return mustJSON(k.encrypt([]byte(s)))
}

// folderID returns the ID of a folder, which is created if needed.
func (v *Vault) folderID(path string) (json.RawMessage, error) {
	if path == "" {
		return null, nil
	}
	if id, ok := v.folders[path]; ok {
		return mustJSON(id), nil
	}
	var created struct{ ID string }
	in := map[string]string{"name": v.client.session.UserKey.encrypt([]byte(path))}
	if err := v.client.call("POST", "/api/folders", in, &created); err != nil {
		return nil, err
	}
	v.folders[path] = created.ID
	return mustJSON(created.ID), nil
}

// send writes an item. Vaultwarden 1.37.5 rejects those which don't tell for
// whom they were encrypted.
func (v *Vault) send(method, path string, body object) error {
	body["encryptedFor"] = mustJSON(v.userID)
	return v.client.call(method, path, body, nil)
}

// create adds a login.
func (v *Vault) create(path string, c Content) error {
	folder, name := splitPath(path)
	if strings.TrimSpace(name) == "" {
		return errors.New("an item needs a name")
	}
	folderID, err := v.folderID(folder)
	if err != nil {
		return err
	}
	it := &Item{Type: typeLogin, raw: object{}, key: v.client.session.UserKey}
	body, err := it.updateBody(c, time.Now())
	if err != nil {
		return err
	}
	body["type"] = mustJSON(typeLogin)
	body["name"] = encryptString(it.key, name)
	body["folderId"] = folderID
	body["favorite"] = mustJSON(false)
	body["reprompt"] = mustJSON(0)
	return v.send("POST", "/api/ciphers", body)
}

func (it *Item) checkWritable() error {
	if it.ReadOnly {
		return fmt.Errorf("%s is read-only", it.Path)
	}
	return nil
}

func (v *Vault) update(it *Item, c Content) error {
	if err := it.checkWritable(); err != nil {
		return err
	}
	body, err := it.updateBody(c, time.Now())
	if err != nil {
		return err
	}
	return v.send("PUT", "/api/ciphers/"+it.ID, body)
}

func (v *Vault) move(it *Item, path string) error {
	if err := it.checkWritable(); err != nil {
		return err
	}
	folder, name := splitPath(path)
	if strings.TrimSpace(name) == "" {
		return errors.New("an item needs a name")
	}
	folderID, err := v.folderID(folder)
	if err != nil {
		return err
	}
	body, err := it.updateBody(it.Content, time.Now())
	if err != nil {
		return err
	}
	body["name"] = encryptString(it.key, name)
	body["folderId"] = folderID
	return v.send("PUT", "/api/ciphers/"+it.ID, body)
}

// trash is a soft delete, the item can be restored from the web vault.
func (v *Vault) trash(it *Item) error {
	return v.client.call("PUT", "/api/ciphers/"+it.ID+"/delete", nil, nil)
}

// The properties of an item that are sent back on update, in addition to the
// object of its type. Leaving one out resets it on the server.
var keptProperties = []string{
	"type", "organizationId", "folderId", "key", "name", "notes", "fields",
	"favorite", "reprompt", "passwordHistory", "archivedDate",
}

// updateBody builds the request which changes the content of an item to c.
// Only what differs is encrypted again, everything else goes back as it came,
// including what this program knows nothing about.
func (it *Item) updateBody(c Content, now time.Time) (object, error) {
	typ := itemTypes[it.Type]
	old := it.Content
	stamp := mustJSON(now.UTC().Format("2006-01-02T15:04:05.000Z"))

	body := object{}
	for _, p := range keptProperties {
		if v, ok := it.raw[p]; ok {
			body[p] = v
		}
	}
	if rev, ok := it.raw["revisionDate"]; ok {
		body["lastKnownRevisionDate"] = rev
	}
	if c.Notes != old.Notes {
		body["notes"] = encryptString(it.key, c.Notes)
	}

	data, err := rawObject(it.raw[typ.json])
	if err != nil {
		return nil, err
	}
	for _, a := range typ.attrs {
		if c.Attrs[a.json] != old.Attrs[a.json] {
			data[a.json] = encryptString(it.key, c.Attrs[a.json])
		}
	}
	if it.Type == typeLogin {
		delete(data, "uri") // a copy of the first of uris, made by the server
		if !slices.Equal(c.URIs, old.URIs) {
			if data["uris"], err = it.mergeURIs(data["uris"], c.URIs); err != nil {
				return nil, err
			}
		}
		if c.Password != old.Password {
			if old.Password != "" {
				history, err := rawList(it.raw["passwordHistory"])
				if err != nil {
					return nil, err
				}
				entry := object{"password": encryptString(it.key, old.Password), "lastUsedDate": stamp}
				history = append([]object{entry}, history...)
				body["passwordHistory"] = mustJSON(history[:min(5, len(history))])
				data["passwordRevisionDate"] = stamp
			}
			data["password"] = encryptString(it.key, c.Password)
		}
	}
	body[typ.json] = mustJSON(data)

	if !slices.Equal(c.Fields, old.Fields) {
		if body["fields"], err = it.mergeFields(c.Fields); err != nil {
			return nil, err
		}
	}
	return body, nil
}

// mergeURIs keeps the match settings of the URIs that stay, and of those
// edited in place.
func (it *Item) mergeURIs(raw json.RawMessage, uris []string) (json.RawMessage, error) {
	all, err := rawList(raw)
	if err != nil {
		return nil, err
	}
	var before []object // those shown, hence in the order of Content.URIs
	for _, u := range all {
		if rawString(u, "uri") != "" {
			before = append(before, u)
		}
	}
	out := []object{}
	for i, uri := range uris {
		if j := slices.Index(it.Content.URIs, uri); j >= 0 {
			out = append(out, before[j])
			continue
		}
		u := object{"match": null}
		if len(uris) == len(before) {
			u = before[i]
		}
		// Clients ignore the URIs of some items without a valid checksum.
		sum := sha256.Sum256([]byte(uri))
		u["uri"] = encryptString(it.key, uri)
		u["uriChecksum"] = encryptString(it.key, b64.EncodeToString(sum[:]))
		out = append(out, u)
	}
	return mustJSON(out), nil
}

// mergeFields keeps the type (text, hidden, boolean) of the fields, which are
// matched by name, or by position when one was merely renamed.
func (it *Item) mergeFields(fields []Field) (json.RawMessage, error) {
	before, err := rawList(it.raw["fields"])
	if err != nil {
		return nil, err
	}
	var linked, shown []object
	for _, f := range before {
		if isLinkedField(f) {
			linked = append(linked, f)
		} else {
			shown = append(shown, f)
		}
	}
	out := []object{}
	used := make([]bool, len(shown))
	for i, f := range fields {
		n := object{"type": mustJSON(0), "linkedId": null}
		if len(fields) == len(shown) {
			n["type"] = shown[i]["type"]
		}
		for j, o := range it.Content.Fields {
			if !used[j] && o.Name == f.Name {
				used[j], n = true, shown[j]
				break
			}
		}
		n["name"] = encryptString(it.key, f.Name)
		n["value"] = encryptString(it.key, f.Value)
		out = append(out, n)
	}
	return mustJSON(append(out, linked...)), nil
}
