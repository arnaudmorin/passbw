package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// Servers hide the newer item types from clients which look too old.
	bitwardenClientVersion = "2025.10.0"
	deviceTypeLinuxCLI     = "25"

	twoFactorAuthenticator = 0
	twoFactorEmail         = 1
	twoFactorYubikey       = 3
	twoFactorRemember      = 5
)

// Session is what stays cached while the vault is unlocked.
type Session struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	UserKey      symKey `json:"user_key"`
}

type Client struct {
	cfg     *Config
	http    *http.Client
	session *Session
	// ask prompts for a secret or, when echo is set, for a plain value.
	ask func(prompt string, echo bool) (string, error)
}

func newClient(cfg *Config) *Client {
	return &Client{
		cfg: cfg,
		http: &http.Client{
			Timeout: 30 * time.Second,
			// Following a redirect could send credentials elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ask: askTTY,
	}
}

type apiError struct {
	Status  int
	Message string
	// Set when the server wants a second factor.
	TwoFactor []int
}

func (e *apiError) Error() string { return e.Message }

func newAPIError(resp *http.Response, body []byte) *apiError {
	e := &apiError{Status: resp.StatusCode}
	var b struct {
		Message          string
		ErrorDescription string `json:"error_description"`
		ErrorModel       struct{ Message string }
		Providers        map[string]json.RawMessage `json:"TwoFactorProviders2"`
		ValidationErrors map[string][]string
	}
	// Best effort: the body may well be an HTML page from a proxy.
	_ = json.Unmarshal(body, &b)
	for p := range b.Providers {
		if n, err := strconv.Atoi(p); err == nil {
			e.TwoFactor = append(e.TwoFactor, n)
		}
	}
	for _, m := range b.ValidationErrors {
		if len(m) > 0 && m[0] != "" {
			e.Message = m[0]
		}
	}
	for _, m := range []string{b.ErrorModel.Message, b.Message, b.ErrorDescription} {
		if e.Message == "" {
			e.Message = m
		}
	}
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode/100 == 3 {
		e.Message = fmt.Sprintf("server redirects to %s, check the server URL", loc)
	}
	if e.Message == "" {
		e.Message = "unexpected answer: " + resp.Status
	}
	e.Message = "server: " + printable(e.Message)
	return e
}

func (c *Client) send(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "passbw/"+version)
	req.Header.Set("Device-Type", deviceTypeLinuxCLI)
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", bitwardenClientVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return newAPIError(resp, body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("unexpected answer from %s: %w", req.URL.Path, err)
	}
	return nil
}

func (c *Client) request(method, path string, in any) (*http.Request, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.cfg.Server+path, body)
	if err == nil && in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, err
}

// call makes an authenticated request, renewing the session if it expired.
func (c *Client) call(method, path string, in, out any) error {
	for retried := false; ; retried = true {
		req, err := c.request(method, path, in)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.session.AccessToken)
		err = c.send(req, out)
		var ae *apiError
		if retried || !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized {
			return err
		}
		if err := c.renew(); err != nil {
			return err
		}
	}
}

type tokenResponse struct {
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token"`
	Key            string
	TwoFactorToken string
}

func (c *Client) token(form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequest("POST", c.cfg.Server+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Auth-Email", base64.RawURLEncoding.EncodeToString([]byte(c.email())))
	var t tokenResponse
	if err := c.send(req, &t); err != nil {
		return nil, err
	}
	if t.AccessToken == "" {
		return nil, errors.New("server: no access token in the answer")
	}
	return &t, nil
}

func (c *Client) email() string { return strings.ToLower(strings.TrimSpace(c.cfg.Email)) }

// renew replaces an expired access token, with the master password if the
// refresh token is not good anymore either.
func (c *Client) renew() error {
	t, err := c.token(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"cli"},
		"refresh_token": {c.session.RefreshToken},
	})
	var ae *apiError
	if errors.As(err, &ae) && ae.Status/100 == 4 && ae.Status != http.StatusTooManyRequests {
		return c.login()
	}
	if err != nil {
		return err
	}
	c.session.AccessToken = t.AccessToken
	if t.RefreshToken != "" {
		c.session.RefreshToken = t.RefreshToken
	}
	c.cacheSession()
	return nil
}

// unlock resumes the cached session or asks for the master password.
func (c *Client) unlock() error {
	if data, err := keyringLoad(c.cacheName()); err == nil {
		var s Session
		if json.Unmarshal(data, &s) == nil && len(s.UserKey) == 64 {
			c.session = &s
			c.cacheSession() // like gpg-agent, the timeout counts from the last use
			return nil
		}
	}
	return c.login()
}

func (c *Client) cacheName() string { return "passbw:" + c.cfg.Server + ":" + c.email() }

func (c *Client) cacheSession() {
	timeout, err := c.cfg.lockTimeout()
	if err != nil || timeout == 0 || !keyringSupported {
		return
	}
	data, err := json.Marshal(c.session)
	if err == nil {
		err = keyringSave(c.cacheName(), data, timeout)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not cache the session: %v\n", err)
	}
}

func (c *Client) login() error {
	var kdf kdfParams
	req, err := c.request("POST", "/identity/accounts/prelogin", map[string]string{"email": c.email()})
	if err != nil {
		return err
	}
	if err := c.send(req, &kdf); err != nil {
		return err
	}

	for attempt := 1; ; attempt++ {
		password, err := c.ask(fmt.Sprintf("Master password for %s: ", c.cfg.Email), false)
		if err != nil {
			return err
		}
		wrap, authHash, err := deriveMasterKey(c.email(), password, kdf)
		if err != nil {
			return err
		}
		t, err := c.passwordLogin(authHash)
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && attempt < 3 {
			fmt.Fprintln(os.Stderr, ae.Message)
			continue
		}
		if err != nil {
			return err
		}
		userKey, err := wrap.unwrapKey(t.Key)
		if err != nil {
			return fmt.Errorf("cannot decrypt the account key: %w", err)
		}
		c.session = &Session{t.AccessToken, t.RefreshToken, userKey}
		c.cacheSession()
		return nil
	}
}

func (c *Client) passwordLogin(authHash string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type":       {"password"},
		"username":         {c.email()},
		"password":         {authHash},
		"scope":            {"api offline_access"},
		"client_id":        {"cli"},
		"deviceType":       {deviceTypeLinuxCLI},
		"deviceIdentifier": {c.cfg.DeviceID},
		"deviceName":       {"passbw"},
	}
	if c.cfg.TwoFactorToken != "" {
		form.Set("twoFactorProvider", strconv.Itoa(twoFactorRemember))
		form.Set("twoFactorToken", c.cfg.TwoFactorToken)
	}
	t, err := c.token(form)
	var ae *apiError
	if errors.As(err, &ae) && len(ae.TwoFactor) > 0 {
		if err := c.secondFactor(form, ae.TwoFactor, authHash); err != nil {
			return nil, err
		}
		t, err = c.token(form)
	}
	if err != nil {
		return nil, err
	}
	if t.TwoFactorToken != "" && t.TwoFactorToken != c.cfg.TwoFactorToken {
		c.cfg.TwoFactorToken = t.TwoFactorToken
		if err := c.cfg.save(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not remember this device: %v\n", err)
		}
	}
	return t, nil
}

func (c *Client) secondFactor(form url.Values, offered []int, authHash string) error {
	var provider int
	var prompt string
	switch {
	case slices.Contains(offered, twoFactorAuthenticator):
		provider, prompt = twoFactorAuthenticator, "Authenticator code: "
	case slices.Contains(offered, twoFactorYubikey):
		provider, prompt = twoFactorYubikey, "Touch your YubiKey: "
	case slices.Contains(offered, twoFactorEmail):
		provider, prompt = twoFactorEmail, "Code received by email: "
		req, err := c.request("POST", "/api/two-factor/send-email-login", map[string]string{
			"email":              c.email(),
			"masterPasswordHash": authHash,
			"deviceIdentifier":   c.cfg.DeviceID,
		})
		if err != nil {
			return err
		}
		if err := c.send(req, nil); err != nil {
			return err
		}
	default:
		return errors.New("this account only has two-step login methods which need a browser; " +
			"add an authenticator app, a YubiKey OTP or email")
	}
	code, err := c.ask(prompt, true)
	if err != nil {
		return err
	}
	form.Set("twoFactorProvider", strconv.Itoa(provider))
	form.Set("twoFactorToken", strings.ReplaceAll(code, " ", ""))
	form.Set("twoFactorRemember", "1")
	return nil
}
