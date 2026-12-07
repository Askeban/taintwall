GOCACHE ?= /tmp/go-build
GOPATH  ?= /tmp/go
GOENV    = GOCACHE=$(GOCACHE) GOPATH=$(GOPATH)

.PHONY: build test test-race vet demo bench

build:
	cd src && CGO_ENABLED=0 $(GOENV) go build -o ../taintwall ./cmd/taintwall

vet:
	cd src && $(GOENV) go vet ./...

test:
	cd src && $(GOENV) go test -count=1 ./...

test-race:
	cd src && $(GOENV) go test -race -count=1 ./internal/...

demo: build
	./taintwall demo

bench:
	cd src && $(GOENV) go run ./cmd/taintwall-bench --csv ../docs/security/benchmarks/slice4-results.csv
