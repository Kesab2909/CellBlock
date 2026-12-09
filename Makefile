.PHONY: all build build-bpf proof test vet tidy download clean

all: vet test build

build:
	mkdir -p bin
	cd 02-containment && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../bin/cellblock ./cmd/cellblock
	cd 01-breach-lab/victim-agent && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../../bin/victim-agent .

test:
	cd 01-breach-lab/victim-agent && go test -race -count=1 -v ./...
	cd 02-containment && go test -race -count=1 -v ./...

vet:
	cd 01-breach-lab/victim-agent && go vet ./...
	cd 02-containment && go vet ./...

download:
	cd 01-breach-lab/victim-agent && go mod download && go mod verify
	cd 02-containment && go mod download && go mod verify

tidy: download

build-bpf:
	clang -O2 -g -target bpf -Wall -Werror -c 02-containment/bpf/egress_monitor.bpf.c -o 02-containment/bpf/egress_monitor.bpf.o

proof:
	./03-proof/run_attack_matrix.sh

clean:
	rm -rf bin coverage.out 01-breach-lab/victim-agent/coverage.out 02-containment/coverage.out
