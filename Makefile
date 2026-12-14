.PHONY: test build image smoke chart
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
