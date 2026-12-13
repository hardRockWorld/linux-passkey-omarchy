PREFIX ?= $(HOME)/.local

.PHONY: build test install dist clean help

help:
	@printf '%s\n' \
	  'make build     Build the Passkeys desktop app' \
	  'make test      Build and run the native test suite' \
	  'make install   Install to $(PREFIX) (default: ~/.local)' \
	  'make dist      Build release assets in dist/release' \
	  'make clean     Remove build and dist output'

build:
	./bin/build

test:
	./bin/test

install: build
	cmake --install build --prefix "$(PREFIX)"

dist:
	./scripts/package-release.sh

clean:
	rm -rf build dist
