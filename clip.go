package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const clearClipboardCommand = "__clear-clipboard"

type clipJob struct {
	Secret  string
	Seconds int
}

func clipboardCommands() (copyCmd, pasteCmd []string, err error) {
	selection := os.Getenv("PASSWORD_STORE_X_SELECTION")
	if selection == "" {
		selection = "clipboard"
	}
	switch {
	case os.Getenv("WAYLAND_DISPLAY") != "":
		copyCmd, pasteCmd = []string{"wl-copy"}, []string{"wl-paste", "-n"}
		if selection == "primary" {
			copyCmd, pasteCmd = append(copyCmd, "--primary"), append(pasteCmd, "--primary")
		}
	case os.Getenv("DISPLAY") != "":
		copyCmd = []string{"xclip", "-selection", selection}
		pasteCmd = []string{"xclip", "-o", "-selection", selection}
	default:
		err = errors.New("no X11 or Wayland display detected")
	}
	return copyCmd, pasteCmd, err
}

func setClipboard(s string) error {
	copyCmd, _, err := clipboardCommands()
	if err != nil {
		return err
	}
	cmd := exec.Command(copyCmd[0], copyCmd[1:]...)
	cmd.Stdin = strings.NewReader(s)
	// These tools stay in the background to serve the content: they must not
	// inherit our output, or pipes reading it would never end.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not copy data to the clipboard: %w", err)
	}
	return nil
}

// clip copies a secret, and leaves a process behind to clear it later.
func clip(secret, name string) error {
	seconds, err := envNumber("PASSWORD_STORE_CLIP_TIME", 45)
	if err != nil {
		return err
	}
	if err := setClipboard(secret); err != nil {
		return err
	}
	if err := scheduleClear(clipJob{secret, seconds}); err != nil {
		return fmt.Errorf("the clipboard will not be cleared: %w", err)
	}
	fmt.Printf("Copied %s to clipboard. Will clear in %d seconds.\n", printable(name), seconds)
	return nil
}

func scheduleClear(job clipJob) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, clearClipboardCommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlive the terminal
	stdin, err := cmd.StdinPipe()                        // not arguments, which anyone can see
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(stdin).Encode(job), stdin.Close(), cmd.Process.Release())
}

func cmdClearClipboard() error {
	var job clipJob
	if err := json.NewDecoder(os.Stdin).Decode(&job); err != nil {
		return err
	}
	time.Sleep(time.Duration(job.Seconds) * time.Second)
	_, pasteCmd, err := clipboardCommands()
	if err != nil {
		return err
	}
	// Leave it alone if something else was copied since.
	now, err := exec.Command(pasteCmd[0], pasteCmd[1:]...).Output()
	if err == nil && string(now) != job.Secret {
		return nil
	}
	return setClipboard("")
}
