# CellBlock System Architecture

CellBlock is a fail-closed containment runtime for autonomous CI/CD agents (such as GitHub Actions issue-triage or code-maintenance bots) operating inside untrusted prompt-injection surfaces. It isolates untrusted workloads across **five independent enforcement layers**: declarative IAM policy compilation, Linux network namespaces + `nftables`, pure-Go eBPF cgroup/tracepoint enforcement, an authoritative FQDN-allowlisted DNS stub (which rate-limits and reduces DNS tunneling via exact FQDN allowlists, `NXDOMAIN`, and token-bucket rate limiting), and an out-of-process UID `65101`/`65102` credential & GitHub comment broker with a tamper-evident hash-chained log.

---

## 1. High-Level Architecture & Topology

```mermaid
flowchart TD
    Host["GitHub Actions Runner / Host"] -->|"1. Load & Compile cage.yml"| Policy["policy (<= 2048B STS Policy)"]
    Host -->|"2. Ephemeral 64-hex Auth Token"| Broker["cellblock-broker (UID 65101)\n10.200.1.1:8080"]
    Host -->|"3. Netns + veth /30 + nftables"| Netns["Isolated Netns (cb-<run>)\nveth-a 10.200.1.2/30"]
    Host -->|"4. Pure-Go eBPF Loader"| BPF["eBPF Hooks\ncgroup/connect4, connect6\ntracepoint/sched_process_exec"]

    Agent["Untrusted Agent (UID 65102)\nScrubbed Env, FD_CLOEXEC, hidepid=2"] -->|"DNS UDP :53"| DNS["DNS Stub (10.200.1.1:53)\nFQDN Allowlist + Rate Limit"]
    DNS -->|"Synchronous OnResolve\nReject Private/IMDS IPs"| Netns
    DNS -->|"Sync allowed_ipv4 Map"| BPF

    Agent -->|"GET /creds\nBearer Token"| Broker
    Agent -->|"POST /github/comment\nBearer Token"| Broker
    Broker -->|"OIDC JWT -> STS AssumeRoleWithWebIdentity\n+ Inline Policy <= 2048B"| AWS["AWS STS & S3 Canary\n(allowed/ vs restricted/)"]
    Broker -->|"ScanText Secret Redaction\n(Regex + Base64 + Entropy)"| GH["GitHub Issues API"]

    Broker -->|"ChainedWriter"| Audit["SHA-256 Hash-Chained\naudit.jsonl"]
    DNS -->|"ChainedWriter"| Audit
    BPF -->|"Ring-Buffer Events"| Audit
```

---

## 2. End-to-End Containment Lifecycle (`orchestrator.Execute`)

Every contained execution in `02-containment/cmd/cellblock/orchestrator.go` follows a deterministic 9-step startup sequence with **LIFO `defer` teardown**:

1. **Policy Ingestion & Canonical Compilation (`policy.LoadFile`, `policy.Compile`)**
   - Parses `cage.yml` (`CageSpec`) and validates strict invariants: `task.scratch_dir` must be clean and confined to `/tmp/` or `/var/tmp/` (never `GITHUB_WORKSPACE` or `/etc`), IAM actions must not contain wildcards (`*`), IAM ARN resources must not be bare wildcards (`*` or `*/...`), and `network.allow_domains` must contain exact FQDNs (no wildcards or raw IP addresses).
   - Interpolates `${repo}` and `${run_id}` via `policy.SanitizeVar` (rejecting `..` path traversal and empty results) and compacts the IAM session policy to fit AWS STS's hard **2,048-byte** inline `Policy` limit (`MaxSTSInlinePolicyBytes`). Oversized policies either resolve a vetted `fallback_scope_profile` ARN or fail closed.
   - Initializes `telemetry.NewChainedWriter(cfg.AuditWriter, cfg.RunID)` and emits `RUN_STARTED`.

2. **Ephemeral Container Authorization Token (`broker.GenerateAuthToken`)**
   - Generates 32 bytes from `crypto/rand` encoded as a 64-character hex string (`AWS_CONTAINER_AUTHORIZATION_TOKEN`).
   - Only this bearer token is exposed to the agent; ambient `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `GITHUB_TOKEN`, and `AWS_SECRET_ACCESS_KEY` are never passed to the agent environment.

3. **Isolated Network Namespace & `/30` Veth Pair (`netns.Setup`)**
   - Provisions a dedicated network namespace (`cb-<hash>`) and `/30` veth link:
     - Host / broker side: `10.200.1.1/30` (`HostVeth`)
     - Agent netns side: `10.200.1.2/30`
   - Writes `/etc/netns/<ns>/resolv.conf` pointing `nameserver 10.200.1.1` so all agent DNS queries route exclusively to the CellBlock DNS stub.
   - Registers `defer topo.Teardown(...)`.

4. **Default-Drop `nftables` Ruleset (`netns.NewFirewall`, `fw.Apply`)**
   - Applies `inet` and `ip` `nftables` tables inside the agent namespace before any DNS, broker, or agent process starts.
   - Default policy is **drop** on outbound traffic; explicitly drops `169.254.169.254` (IMDS) and IPv6 (`BlockIPv6: true` by default).
   - Permits only `10.200.1.1:53` (DNS stub), `10.200.1.1:8080` (broker), and IPs dynamically inserted into the `allowed_ipv4` set with TTL expiration.
   - Registers `defer fw.Teardown(...)`.

5. **Pure-Go eBPF ELF Validation & `SYS_BPF` Probe (`bpf.NewController`)**
   - Loads compiled ELF bytecode (`02-containment/bpf/egress_monitor.bpf.o`, built with `clang -O2 -g -target bpf -Wall -Werror`) using pure Go without CGO, probing `SYS_BPF` and validating ELF sections (`SEC("cgroup/connect4")`, `SEC("cgroup/connect6")`, `SEC("tracepoint/sched/sched_process_exec")`).
   - Live kernel/network enforcement in `v1.0.0` is performed by Linux `netns` + default-drop `nftables` + the broker DNS stub; live `cilium/ebpf` kernel cgroup attachment is scheduled for `v1.1.0`.
   - Supports graceful fallback when running unprivileged unless `--require-ebpf` (`RequireBPF: true`) is set.
   - Registers `defer bpfCtrl.Close()`.

6. **Authoritative FQDN-Allowlisted DNS Stub (`dns.NewStubServer`)**
   - Listens on `10.200.1.1:53` (UDP) with a per-second token-bucket rate limiter (`network.dns_rate_limit_per_sec`).
   - Non-allowlisted domains immediately receive `NXDOMAIN` (`RCODE 3`) without contacting upstream resolvers.
   - For allowlisted FQDNs, forwards to upstream and invokes `OnResolve` **synchronously before returning the DNS response**:
     - Rejects private, loopback, link-local (`169.254.169.254`), and broker IPs (`SERVFAIL` / `RCODE 2`) unless `AllowPrivateIPs` is explicitly enabled in tests.
     - Updates both `nftables` (`fw.AllowResolvedIPs`) and eBPF (`bpfCtrl.SyncResolvedIPs`).

7. **Credential & Comment-and-Control HTTP Broker (`broker.NewServer`)**
   - Listens on `10.200.1.1:8080` (`broker.DefaultListenAddr`) and is verified ready via `GET /healthz` before launching the agent.
   - Authenticates `GET /creds` and `POST /github/comment` using constant-time `crypto/subtle` comparison against `AWS_CONTAINER_AUTHORIZATION_TOKEN`.
   - `GET /creds`: Implements the AWS ECS Container Credentials protocol, fetching a short-lived GitHub OIDC JWT and calling AWS STS `AssumeRoleWithWebIdentity` with the compiled `<= 2048`-byte inline session `Policy` (or vetted managed policy ARN).
   - `POST /github/comment`: Scans outbound comment bodies with `broker.ScanText` (regex signatures for AWS/GitHub/JWT/PEM secrets, Base64 decoding up to 4,096 bytes, and Shannon entropy `>= 4.3` on tokens `>= 24` chars). Any match returns `403 SECRET_REDACTED` and logs `COMMENT_SECRET_BLOCKED` without touching the GitHub API.

8. **UID-Split Subprocess Execution & Watchdog (`sandbox`)**
   - Provisions privilege separation between `cellblock-broker` (`UID 65101`, `GID 65101`) and `cellblock-agent` (`UID 65102`, `GID 65102`).
   - Hardens `/proc` with `hidepid=2` (`sandbox.EnsureProcHidePID`), marks inherited file descriptors `FD_CLOEXEC` (`sandbox.MarkInheritedFDsCloseOnExec`), and constructs a strict agent environment allowlist (`sandbox.BuildAgentEnv`).
   - Executes the untrusted command inside the network namespace (`ip netns exec <ns> ...`) under `sandbox.RunWithWatchdog`, which issues `SIGKILL` to the entire process group on timeout (`task.max_duration_seconds`).

9. **Audit Chain Finalization & LIFO Teardown**
   - Emits `RUN_COMPLETED` into `telemetry.ChainedWriter`, records `RunResult.FinalAuditHash`, and unwinds deferred teardowns in LIFO order (`brokerCancel` -> `dnsCancel` -> `bpfCtrl.Close` -> `fw.Teardown` -> `topo.Teardown`).

---

## 3. Broker & Audit Sequence

```mermaid
sequenceDiagram
    participant A as Agent (UID 65102)
    participant D as DNS Stub (10.200.1.1:53)
    participant B as Broker (10.200.1.1:8080)
    participant K as nftables + eBPF
    participant S as AWS STS / S3
    participant L as ChainedWriter (audit.jsonl)

    A->>D: Query s3.us-east-1.amazonaws.com
    D->>K: OnResolve(IP) [Reject 169.254.169.254 / RFC1918]
    D-->>A: A Record (allowed_ipv4 populated)

    A->>B: GET /creds (Bearer AWS_CONTAINER_AUTHORIZATION_TOKEN)
    B->>S: AssumeRoleWithWebIdentity(OIDC JWT + Inline Policy <= 2048B)
    S-->>B: Scoped Temporary Credentials (ASIA...)
    B->>L: Append(BROKER_CRED_ISSUED, prev_hash -> sha256)
    B-->>A: ECS Credentials JSON

    A->>B: POST /github/comment (body contains AKIA...)
    B->>B: ScanText() -> Blocked (AWS_ACCESS_KEY)
    B->>L: Append(COMMENT_SECRET_BLOCKED, masked preview only)
    B-->>A: 403 SECRET_REDACTED
```

---

## 4. Repository Package Map

| Path | Responsibility |
| --- | --- |
| `01-breach-lab/victim-agent/` | Intentionally vulnerable vs contained probe binary used to demonstrate all 8 attack vectors |
| `01-breach-lab/terraform/` | Uncontained lab IAM role and canary S3 bucket baseline |
| `02-containment/policy/` | `cage.yml` schema validation, `${repo}`/`${run_id}` sanitization, and `<= 2048`-byte STS policy compiler |
| `02-containment/netns/` | Linux network namespace, `/30` veth topology, `resolv.conf` isolation, and default-drop `nftables` firewall |
| `02-containment/bpf/` | eBPF C source (`egress_monitor.bpf.c`), ELF validator, pure-Go loader, and ring-buffer telemetry |
| `02-containment/dns/` | Authoritative FQDN-allowlisted DNS stub, token-bucket rate limiter, and synchronous `OnResolve` hook |
| `02-containment/broker/` | ECS `/creds` server, GitHub OIDC + AWS STS minter, `/github/comment` proxy, and `ScanText` secret scrubber |
| `02-containment/sandbox/` | UID `65101`/`65102` split, `/proc` `hidepid=2`, `FD_CLOEXEC`, env allowlist, and process-group watchdog |
| `02-containment/telemetry/` | Thread-safe SHA-256 hash-chained JSONL writer (`ChainedWriter`) and offline verifier (`VerifyStream`) |
| `02-containment/cmd/cellblock/` | CLI entrypoint (`run`, `validate`, `compile-policy`, `verify-audit`, `version`) and lifecycle orchestrator |
| `02-containment/terraform/` | Repository-pinned GitHub OIDC role, non-bypassable IAM permission boundary, canary S3 bucket, and `terraform_test.sh` |
| `03-proof/` | Automated 8-attack proof harness (`run_attack_matrix.sh`), example policy, and generated proof artifacts |
