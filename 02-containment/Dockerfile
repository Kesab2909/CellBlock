# syntax=docker/dockerfile:1

# Stage 1: Compile CO-RE eBPF bytecode without shipping clang/llvm in runtime
FROM debian:bookworm-slim AS bpf-builder

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      clang \
      llvm && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY bpf/egress_monitor.bpf.c ./bpf/egress_monitor.bpf.c

RUN mkdir -p /out && \
    clang -O2 -g -target bpf -Wall -Werror -c bpf/egress_monitor.bpf.c -o /out/egress_monitor.bpf.o

# Stage 2: Build static CGO-disabled cellblock binary
FROM golang:1.24-bookworm AS go-builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cellblock ./cmd/cellblock

# Stage 3: Minimal hardened containment runtime
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates \
      iproute2 \
      nftables \
      util-linux && \
    rm -rf /var/lib/apt/lists/*

# Pre-provision strict UID/GID split (65101 broker vs 65102 agent)
RUN groupadd -g 65101 cellblock-broker && \
    useradd -r -u 65101 -g 65101 -d /run/cellblock-broker -s /usr/sbin/nologin cellblock-broker && \
    install -d -m 0700 -o 65101 -g 65101 /run/cellblock-broker && \
    groupadd -g 65102 cellblock-agent && \
    useradd -r -u 65102 -g 65102 -d /tmp/cellblock-work -s /usr/sbin/nologin cellblock-agent && \
    install -d -m 0700 -o 65102 -g 65102 /tmp/cellblock-work

COPY --from=go-builder --chown=root:root --chmod=0755 /out/cellblock /usr/local/bin/cellblock
COPY --from=bpf-builder --chown=root:root --chmod=0644 /out/egress_monitor.bpf.o /usr/local/lib/cellblock/egress_monitor.bpf.o
COPY --chown=root:root --chmod=0755 scripts/entrypoint.sh /usr/local/bin/cellblock-entrypoint.sh

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/cellblock", "version"]

ENTRYPOINT ["/usr/local/bin/cellblock-entrypoint.sh"]
CMD ["--help"]
