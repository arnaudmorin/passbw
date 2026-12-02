//go:build !linux

package main

import (
	"errors"
	"time"
)

// Without the Linux keyring the master password is asked for every time.

const keyringSupported = false

var errNoKeyring = errors.New("no keyring on this platform")

func keyringSave(string, []byte, time.Duration) error { return errNoKeyring }
func keyringLoad(string) ([]byte, error)              { return nil, errNoKeyring }
func keyringDelete(string) (bool, error)              { return false, nil }
