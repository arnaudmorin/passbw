package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

// secureTempDir prefers memory over disk.
func secureTempDir() (string, error) {
	if dir, err := os.MkdirTemp("/dev/shm", "passbw."); err == nil {
		return dir, nil
	}
	if err := yesno("Your system does not have /dev/shm, the decrypted content would be written to disk while you edit it. Continue?"); err != nil {
		return "", err
	}
	return os.MkdirTemp("", "passbw.")
}

// editText lets the user change text, then hands the result to save until it
// succeeds or the user gives up.
func editText(name, text string, save func(string) error) error {
	dir, err := secureTempDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	// Ctrl-C is for the editor. Should the terminal go away, clean up.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	go func() {
		for s := range signals {
			if s != syscall.SIGINT {
				os.RemoveAll(dir)
				os.Exit(1)
			}
		}
	}()

	base := strings.NewReplacer("/", "-", "\x00", "").Replace(name)
	if len(base) > 100 {
		base = base[:100]
	}
	file := filepath.Join(dir, base+".txt")
	if text != "" {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			return err
		}
	}
	for {
		if err := runEditor(file); err != nil {
			return err
		}
		edited, err := os.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) || err == nil && strings.TrimSpace(string(edited)) == "" {
			return errors.New("new password not saved")
		}
		if err != nil {
			return err
		}
		if strings.TrimSuffix(string(edited), "\n") == strings.TrimSuffix(text, "\n") {
			return errors.New("password unchanged")
		}
		err = save(string(edited))
		if err == nil || !isTTY(os.Stdin) {
			return err
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		if yesno("Your changes are not saved. Would you like to edit and try again?") != nil {
			return errAborted
		}
	}
}

func runEditor(file string) error {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "vi"
	}
	// Through a shell, as EDITOR may come with arguments.
	cmd := exec.Command("sh", "-c", editor+` "$1"`, "sh", file)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor failed, nothing was saved: %w", err)
	}
	return nil
}
