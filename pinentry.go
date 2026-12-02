package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// askPinentry prompts with a window, for when there is no terminal such as
// from a window manager's key binding.
func askPinentry(prompt string) (string, error) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return "", errors.New("the vault is locked and there is no terminal to ask for the password")
	}
	cmd := exec.Command("pinentry")
	in, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("the vault is locked and there is no way to ask for the password: %w", err)
	}
	defer cmd.Wait()
	defer in.Close()

	// The Assuan protocol: each command is answered by OK or ERR, preceded by
	// D lines with the data. Both directions are percent-encoded.
	answers := bufio.NewReader(out)
	answer := func() (data string, err error) {
		for {
			line, err := answers.ReadString('\n')
			if err != nil {
				return "", fmt.Errorf("pinentry: %w", err)
			}
			line = strings.TrimSuffix(line, "\n")
			switch {
			case strings.HasPrefix(line, "D "):
				d, err := url.PathUnescape(line[2:])
				if err != nil {
					return "", errors.New("pinentry: malformed answer")
				}
				data += d
			case line == "OK" || strings.HasPrefix(line, "OK "):
				return data, nil
			case strings.HasPrefix(line, "ERR "):
				if strings.Contains(strings.ToLower(line), "cancel") {
					return "", errAborted
				}
				return "", errors.New("pinentry: " + line[4:])
			}
		}
	}
	if _, err := answer(); err != nil { // greeting
		return "", err
	}
	desc := strings.ReplaceAll(strings.TrimSuffix(printable(prompt), ": "), "%", "%25")
	for _, c := range []string{"SETTITLE " + program, "SETDESC " + desc, "SETPROMPT " + program + ":"} {
		fmt.Fprintln(in, c)
		if _, err := answer(); err != nil {
			return "", err
		}
	}
	fmt.Fprintln(in, "GETPIN")
	return answer()
}
