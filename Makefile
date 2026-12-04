export GO ?= go
export CGO_ENABLED = 0

VERSION := $(shell git describe --always --tags --match 'v*' --dirty 2>/dev/null || echo dev)

.PHONY: all
all: moleproxy

.PHONY: moleproxy
moleproxy:
	${GO} build -trimpath -ldflags "-s -w -X 'main.version=${VERSION}'" ./cmd/moleproxy

.PHONY: clean
clean:
	${RM} moleproxy
