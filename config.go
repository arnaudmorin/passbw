package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is stored in ~/.config/passbw/config.json. It never holds the master
// password nor anything that can decrypt the vault.
type Config struct {
	Server      string `json:"server"`
	Email       string `json:"email"`
	LockTimeout string `json:"lock_timeout"`
	DeviceID    string `json:"device_id"`
	// TwoFactorToken lets this device skip the second factor. The server
	// still requires the master password along with it.
	TwoFactorToken string `json:"two_factor_token,omitempty"`
}

const defaultLockTimeout = 15 * time.Minute

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "passbw", "config.json"), nil
}

func loadConfig() (*Config, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("not configured yet. Try \"%s login\"", program)
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Server, err = normalizeServer(c.Server); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Email == "" {
		return nil, fmt.Errorf("%s: email is missing", path)
	}
	if _, err := c.lockTimeout(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.DeviceID == "" {
		c.DeviceID = newUUID()
		if err := c.save(); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

func (c *Config) save() error {
	path, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (c *Config) lockTimeout() (time.Duration, error) {
	if c.LockTimeout == "" {
		return defaultLockTimeout, nil
	}
	d, err := time.ParseDuration(c.LockTimeout)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid lock_timeout %q (use something like \"15m\", or \"0s\" to never cache)", c.LockTimeout)
	}
	return d, nil
}

func normalizeServer(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s == "" {
		return "", errors.New("server is missing")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("invalid server URL %q", s)
	}
	return s, nil
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
