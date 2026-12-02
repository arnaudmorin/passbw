package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer mimics what matters of Vaultwarden: in particular an update
// replaces the whole item, so that whatever the client leaves out is lost.
type fakeServer struct {
	*httptest.Server
	mu       sync.Mutex
	password string
	authHash string
	wrapped  string
	userKey  symKey
	orgKey   symKey
	profile  map[string]any
	folders  []object
	ciphers  []object
	totp     string // required second factor, if any
	remember string
	access   string
	refresh  string
	logins   int
	serial   int
}

const testEmail = "User@Example.com"

func randomKey() symKey {
	k := make(symKey, 64)
	rand.Read(k)
	return k
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{password: "correct horse", userKey: randomKey(), orgKey: randomKey()}
	wrap, hash, err := deriveMasterKey(strings.ToLower(testEmail), f.password, kdfParams{KdfIterations: 5000})
	if err != nil {
		t.Fatal(err)
	}
	f.authHash, f.wrapped = hash, wrap.encrypt(f.userKey)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	org, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, f.orgKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.profile = map[string]any{
		"id":            "user1",
		"privateKey":    f.userKey.encrypt(der),
		"organizations": []any{map[string]any{"id": "org1", "key": "4." + b64.EncodeToString(org)}},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"kdf": 0, "kdfIterations": 5000, "kdfMemory": nil, "kdfParallelism": nil})
	})
	mux.HandleFunc("POST /identity/connect/token", f.token)
	mux.HandleFunc("GET /api/sync", f.auth(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"profile": f.profile, "folders": f.folders, "ciphers": f.ciphers})
	}))
	mux.HandleFunc("POST /api/folders", f.auth(func(w http.ResponseWriter, r *http.Request) {
		var in object
		json.NewDecoder(r.Body).Decode(&in)
		reply(w, 200, f.addFolder(rawString(in, "name")))
	}))
	mux.HandleFunc("POST /api/ciphers", f.auth(func(w http.ResponseWriter, r *http.Request) {
		f.store(w, r, object{"id": mustJSON(f.newID()), "deletedDate": null})
	}))
	mux.HandleFunc("PUT /api/ciphers/{id}", f.auth(func(w http.ResponseWriter, r *http.Request) {
		if c := f.cipher(r.PathValue("id")); c != nil {
			f.store(w, r, c)
			return
		}
		reply(w, 404, nil)
	}))
	mux.HandleFunc("PUT /api/ciphers/{id}/delete", f.auth(func(w http.ResponseWriter, r *http.Request) {
		f.cipher(r.PathValue("id"))["deletedDate"] = mustJSON(time.Now())
	}))
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, msg string) {
	reply(w, 400, map[string]any{"message": msg, "validationErrors": map[string]any{"": []string{msg}}})
}

func (f *fakeServer) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+f.access {
			reply(w, 401, nil)
			return
		}
		h(w, r)
	}
}

func (f *fakeServer) newID() string {
	f.serial++
	return fmt.Sprintf("%08d-0000-4000-8000-000000000000", f.serial)
}

func (f *fakeServer) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r.ParseForm()
	out := map[string]any{"token_type": "Bearer", "expires_in": 7200}
	switch r.Form.Get("grant_type") {
	case "refresh_token":
		if f.refresh == "" || r.Form.Get("refresh_token") != f.refresh {
			reply(w, 401, nil)
			return
		}
	case "password":
		for _, k := range []string{"client_id", "scope", "deviceIdentifier", "deviceName", "deviceType"} {
			if r.Form.Get(k) == "" {
				fail(w, k+" cannot be blank")
				return
			}
		}
		if r.Form.Get("username") != strings.ToLower(testEmail) || r.Form.Get("password") != f.authHash {
			fail(w, "Username or password is incorrect. Try again")
			return
		}
		if f.totp != "" {
			given := r.Form.Get("twoFactorProvider") + ":" + r.Form.Get("twoFactorToken")
			switch {
			case given == "0:"+f.totp:
				f.remember = "remember" + f.newID()
				out["TwoFactorToken"] = f.remember
			case f.remember != "" && given == "5:"+f.remember:
			default:
				reply(w, 400, map[string]any{"error": "invalid_grant", "error_description": "Two factor required.",
					"TwoFactorProviders": []string{"0"}, "TwoFactorProviders2": map[string]any{"0": nil}})
				return
			}
		}
		f.logins++
		f.refresh = "refresh" + f.newID()
		out["Key"] = f.wrapped
	}
	f.access = "access" + f.newID()
	out["access_token"], out["refresh_token"] = f.access, f.refresh
	reply(w, 200, out)
}

func (f *fakeServer) addFolder(encName string) object {
	o := object{"id": mustJSON(f.newID()), "name": mustJSON(encName)}
	f.folders = append(f.folders, o)
	return o
}

func (f *fakeServer) cipher(id string) object {
	for _, c := range f.ciphers {
		if rawString(c, "id") == id {
			return c
		}
	}
	return nil
}

var cipherProperties = []string{"type", "organizationId", "folderId", "key", "name", "notes", "fields", "favorite",
	"reprompt", "passwordHistory", "archivedDate", "login", "secureNote", "card", "identity", "sshKey"}

func (f *fakeServer) store(w http.ResponseWriter, r *http.Request, c object) {
	var in object
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, err.Error())
		return
	}
	if rawString(in, "encryptedFor") != f.profile["id"] {
		reply(w, 422, nil)
		return
	}
	if rev := rawString(in, "lastKnownRevisionDate"); rev != "" && rev != rawString(c, "revisionDate") {
		fail(w, "The client copy of this cipher is out of date. Resync the client and try again.")
		return
	}
	if rawString(in, "name") == "" {
		fail(w, "The Name field is required.")
		return
	}
	for _, p := range cipherProperties {
		c[p] = null
		if v, ok := in[p]; ok {
			c[p] = v
		}
	}
	c["revisionDate"] = mustJSON(time.Now().UTC().Format(time.RFC3339Nano))
	if !slices.ContainsFunc(f.ciphers, func(o object) bool { return rawString(o, "id") == rawString(c, "id") }) {
		f.ciphers = append(f.ciphers, c)
	}
	reply(w, 200, c)
}

// add stores an item, given with $-prefixed strings where they are encrypted.
func (f *fakeServer) add(key symKey, item string) object {
	var v any
	if err := json.Unmarshal([]byte(item), &v); err != nil {
		panic(err)
	}
	var enc func(v any) any
	enc = func(v any) any {
		switch v := v.(type) {
		case string:
			if s, ok := strings.CutPrefix(v, "$"); ok {
				return key.encrypt([]byte(s))
			}
		case []any:
			for i := range v {
				v[i] = enc(v[i])
			}
		case map[string]any:
			for k := range v {
				v[k] = enc(v[k])
			}
		}
		return v
	}
	o, err := rawObject(mustJSON(enc(v)))
	if err != nil {
		panic(err)
	}
	o["id"] = mustJSON(f.newID())
	o["revisionDate"] = mustJSON("2026-01-02T03:04:05.000000Z")
	f.ciphers = append(f.ciphers, o)
	return o
}
