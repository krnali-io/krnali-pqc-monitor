.PHONY: test build image smoke chart local laptop browser processes test-browser
IMAGE ?= krnali-pqc-monitor:dev

test:
	test -z "$$(gofmt -l cmd test/fixture)"
	go vet ./...
	go test -race -count=1 ./...
	./test/chart.sh

build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/krnali-pqc-monitor ./cmd/krnali-pqc-monitor

image:
	docker build -t "$(IMAGE)" .

smoke:
	./test/kind.sh

chart:
	mkdir -p dist
	helm package charts/krnali-pqc-monitor -d dist

# Local-only desktop companion. Never copied into the cluster image.
local:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/krnali-pqc-local ./cmd/krnali-pqc-local

laptop: local
	./bin/krnali-pqc-local laptop -interval 5s

processes: local
	./bin/krnali-pqc-local laptop -all

browser: local
	./bin/krnali-pqc-local browser

test-browser:
	PQC_TEST_CHROME=1 go test -race -count=1 -v -run '^TestBrowserLoopback$$' ./cmd/krnali-pqc-local
