export GO ?= go
export CGO_ENABLED = 0

MOLEPROXY_LDFLAGS := -s -w
ifdef VERSION
MOLEPROXY_LDFLAGS += -X 'main.version=${VERSION}'
endif

.PHONY: all
all: moleproxy

.PHONY: moleproxy
moleproxy:
	${GO} build -trimpath -ldflags "${MOLEPROXY_LDFLAGS}" ./cmd/moleproxy

.PHONY: clean
clean:
	${RM} moleproxy
