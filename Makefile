PREFIX  ?= $(HOME)/.local
BINDIR  ?= $(shell go env GOPATH)/bin
SHELLNAME ?= $(notdir $(shell printenv SHELL))
ifeq ($(SHELLNAME),zsh)
COMPDIR  ?= $(PREFIX)/share/zsh/site-functions
COMPFILE  = completion.zsh
COMPNAME  = _passbw
else
COMPDIR  ?= $(PREFIX)/share/bash-completion/completions
COMPFILE  = completion.bash
COMPNAME  = passbw
endif
FUZZTIME ?= 1m

export CGO_ENABLED = 0

.PHONY: all build install uninstall dist test fuzz check clean

all: build

build:
	go build -trimpath -ldflags "-s -w" -o passbw .

install: build
	install -D -m 755 passbw "$(DESTDIR)$(BINDIR)/passbw"
	install -D -m 755 passbw-menu "$(DESTDIR)$(BINDIR)/passbw-menu"
	install -D -m 644 $(COMPFILE) "$(DESTDIR)$(COMPDIR)/$(COMPNAME)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/passbw" "$(DESTDIR)$(BINDIR)/passbw-menu" "$(DESTDIR)$(COMPDIR)/$(COMPNAME)"

# An archive to extract into ~/.local or /usr/local.
dist:
	rm -rf dist
	$(MAKE) install DESTDIR=dist PREFIX= BINDIR=/bin SHELLNAME=bash
	install -D -m 644 completion.zsh dist/share/zsh/site-functions/_passbw
	tar -C dist --owner=0 --group=0 -czf passbw-$(shell go env GOOS)-$(shell go env GOARCH).tar.gz bin share

test:
	go test -count=1 .

fuzz:
	go test -run - -fuzz FuzzRoundTrip -fuzztime $(FUZZTIME) .

check: test
	go vet .
	@test -z "$$(gofmt -l .)" || { echo "run gofmt on:"; gofmt -l .; exit 1; }

clean:
	rm -rf passbw dist passbw-*.tar.gz
