package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"unicode"

	"golang.org/x/term"
)

func isTTY(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// askTTY talks to the terminal itself, so that stdin and stdout can be pipes.
// Without a terminal, it falls back to a window.
func askTTY(prompt string, echo bool) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return askPinentry(prompt)
	}
	defer tty.Close()
	fmt.Fprint(tty, printable(prompt))
	if echo {
		return readLine(tty)
	}

	// Ctrl-C must not leave the terminal without echo.
	fd := int(tty.Fd())
	if state, err := term.GetState(fd); err == nil {
		interrupted := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(interrupted, os.Interrupt)
		defer close(done)
		defer signal.Stop(interrupted)
		go func() {
			select {
			case <-interrupted:
				_ = term.Restore(fd, state)
				fmt.Fprintln(tty)
				os.Exit(130)
			case <-done:
			}
		}()
	}
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(tty)
	return string(b), err
}

// readLine reads byte by byte, not to swallow what follows the line.
func readLine(r io.Reader) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 && b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[:n]...)
		if err == io.EOF && len(line) > 0 {
			return string(line), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// yesno asks for a confirmation, which is implied without a terminal just
// like in pass.
func yesno(question string) error {
	if !isTTY(os.Stdin) {
		return nil
	}
	fmt.Printf("%s [y/N] ", printable(question))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.TrimSpace(answer); a != "y" && a != "Y" {
		return errAborted
	}
	return nil
}

// printable neutralizes control characters in names, which may have been
// chosen by someone else.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// style wraps s in an ANSI sequence if stdout is a terminal.
func style(code, s string) string {
	if !isTTY(os.Stdout) || os.Getenv("NO_COLOR") != "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
