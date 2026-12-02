package main

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// The unlocked session lives in the kernel's per-user keyring: it stays in
// kernel memory, never reaches the disk, and the kernel drops it on timeout.

const keyringSupported = true

// Full access for the possessor and for processes of the same user. The
// latter is required as not every login session links the user keyring.
const keyPerm = 0x3f3f0000

func keyringSave(name string, data []byte, timeout time.Duration) error {
	// The process keyring belongs to the thread's credentials.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Permissions and timeout are set before the key becomes reachable.
	id, err := unix.AddKey("user", name, data, unix.KEY_SPEC_PROCESS_KEYRING)
	if err != nil {
		return err
	}
	if err := unix.KeyctlSetperm(id, keyPerm); err != nil {
		return err
	}
	secs := max(int(timeout/time.Second), 1)
	if _, err := unix.KeyctlInt(unix.KEYCTL_SET_TIMEOUT, id, secs, 0, 0); err != nil {
		return err
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_LINK, id, unix.KEY_SPEC_USER_KEYRING, 0, 0)
	return err
}

func keyringLoad(name string) ([]byte, error) {
	id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", name, 0)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 32767) // the maximum payload of a "user" key
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return nil, err
	}
	return buf[:min(n, len(buf))], nil
}

// keyringDelete reports whether there was something to delete.
func keyringDelete(name string) (bool, error) {
	id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", name, 0)
	if err != nil {
		return false, nil
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_INVALIDATE, id, 0, 0, 0)
	return err == nil, err
}
