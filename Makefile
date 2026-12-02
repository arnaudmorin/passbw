PREFIX  ?= $(HOME)/.local
BINDIR  ?= $(shell go env GOPATH)/bin
COMPDIR ?= $(PREFIX)/share/bash-completion/completions
FUZZTIME ?= 1m

export CGO_ENABLED = 0

.PHONY: all build install uninstall dist test fuzz check clean

all: build

build:
	go build -trimpath -ldflags "-s -w" -o passbw .

install: build
	install -D -m 755 passbw "$(DESTDIR)$(BINDIR)/passbw"
	install -D -m 755 passbw-menu "$(DESTDIR)$(BINDIR)/passbw-menu"
	install -D -m 644 completion.bash "$(DESTDIR)$(COMPDIR)/passbw"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/passbw" "$(DESTDIR)$(BINDIR)/passbw-menu" "$(DESTDIR)$(COMPDIR)/passbw"

# An archive to extract into ~/.local or /usr/local.
dist:
	rm -rf dist
	$(MAKE) install DESTDIR=dist PREFIX= BINDIR=/bin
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
