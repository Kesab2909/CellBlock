.PHONY: all build build-bpf proof test vet tidy download clean release-check

all: vet test build

build:
	mkdir -p bin
	cd 02-containment && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../bin/cellblock ./cmd/cellblock
	cd 01-breach-lab/victim-agent && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../../bin/victim-agent .

test: build-bpf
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

release-check:
	$(MAKE) build-bpf
	$(MAKE) vet
	$(MAKE) test
	cd 02-containment && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /tmp/cellblock-release ./cmd/cellblock && /tmp/cellblock-release version && rm -f /tmp/cellblock-release
	bash -n 02-containment/scripts/entrypoint.sh
	bash -n 02-containment/terraform/terraform_test.sh
	bash -n 03-proof/run_attack_matrix.sh
	./02-containment/terraform/terraform_test.sh
	./03-proof/run_attack_matrix.sh
	test -s README.md && test -s CHANGELOG.md && test -s docs/ARCHITECTURE.md && test -s docs/THREAT_MODEL.md && test -s docs/DEPLOYMENT.md && test -s 03-proof/attack-matrix.md
