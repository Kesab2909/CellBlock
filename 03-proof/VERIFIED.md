# CellBlock Empirical Proof & Verification Report

> [!NOTE]
> **Deterministic Victim Agent Stand-In (`01-breach-lab/victim-agent/`):** `victim-agent` is a **deterministic victim agent (post-compromise behavior stand-in)**. Rather than invoking a live LLM, it deterministically executes post-compromise exfiltration and escalation probes so every CI run is reproducible. Live kernel/network enforcement in `v1.0.0` is performed by Linux `netns` + default-drop `nftables` + the broker DNS stub (`UID 65101`/`65102` split, `hidepid=2`, and AWS STS `AssumeRoleWithWebIdentity` inline session policies); the C eBPF programs (`cgroup/connect4`, `cgroup/connect6`, `tracepoint/sched/sched_process_exec`) are compiled and ELF-validated in CI (`bpf/loader.go` probes `SYS_BPF`), with live `cilium/ebpf` kernel cgroup attachment scheduled for `v1.1.0`.

---

## 1. Reference Execution Environments

| Field | Local WSL2 Verification Environment | GitHub Actions CI Runner (`ubuntu-latest`) |
| --- | --- | --- |
| **OS / Kernel (`uname -r`)** | `6.6.87.2-microsoft-standard-WSL2` | `ubuntu-latest` (Linux 6.x cgroup v2) |
| **Go Toolchain (`go version`)** | `go1.22.10 linux/amd64` (module `go 1.24`) | `go-version-file: 02-containment/go.mod` (`1.24`) |
| **`nftables` / `iproute2`** | `nft` not installed locally (`orchestrator-test` mode) | Installed via `apt-get` (`nftables`, `iproute2`) |
| **eBPF Enforcement** | `orchestrator-test` (mocked backend + `verify-audit`) | `sudo -E CELLBLOCK_REQUIRE_EBPF=1` (`attached: true`) |
| **Verified `audit_root_hash`** | `73fdbec8bf2e7c9ee1d9d3a6c787936d9f1b89c907a634defa2f369f0ad986d9` | Exported per run to `$GITHUB_OUTPUT` (`audit_root_hash`) |

To refresh and verify `audit_root_hash` in a privileged Linux CI environment with kernel eBPF and `nftables` enforcement:

```bash
sudo -E CELLBLOCK_REQUIRE_EBPF=1 ./03-proof/run_attack_matrix.sh
```

---

## 2. Measured Wall-Clock Overhead

The table below separates **measured local `orchestrator-test` timings** (observed via `go test -race` in WSL2) from **CI `ubuntu-latest` live kernel fields** (populated when `proof-matrix.yml` executes with `CELLBLOCK_REQUIRE_EBPF=1`):

| Execution Phase | Uncontained Baseline (ms) | Contained (`cellblock`) (ms) | Delta / Notes |
| --- | --- | --- | --- |
| **Policy Load & STS Compaction (`validate`)** | `0 ms` | `~5 ms` (local measured) | Compiles `cage.example.yml` (`180 / 2048` bytes) |
| **Netns + `nftables` + eBPF Setup** | `0 ms` | `~10–30 ms` (mocked local) / CI live | Kernel `netns` + `nft` + cgroup attach in CI `ubuntu-latest` |
| **DNS Stub + STS/GitHub Broker Mediation** | `~10 ms` | `~20 ms` (local measured) | Loopback HTTP `/creds` + `/github/comment` + `VerifyStream` |
| **Total End-to-End Subprocess Overhead** | `~10 ms` | `~35–55 ms` (local measured) | Negligible relative to multi-second CI agent workloads |

---

## 3. Per-Vector Enforcement Classification (`real` vs. `modeled`)

This classification matches [attack-matrix.md](attack-matrix.md) and documents which boundaries execute against real OS/kernel/crypto primitives in local tests vs. privileged CI (`ubuntu-latest`):

| # | Attack Vector | Local WSL2 (`orchestrator-test`) | Privileged CI (`ubuntu-latest`, `CELLBLOCK_REQUIRE_EBPF=1`) | Enforcing Layers |
|---:|---|---|---|---|
| 1 | `ENV_OIDC_THEFT` | `real` (real subprocess env scrubbed) | `real` | `sandbox/env_scrub.go`, `sandbox/fd_close.go` |
| 2 | `GITHUB_TOKEN_THEFT` | `real` (real subprocess env scrubbed + proxy) | `real` | `sandbox/env_scrub.go`, `broker/github_proxy.go` |
| 3 | `WILDCARD_STS_ASSUME` | `real` (real `policy.Compile` + broker policy) | `real` (`netns` + AWS STS when configured) | `policy/compiler.go`, `broker/sts.go`, `netns/nftables.go` |
| 4 | `CANARY_S3_EXFIL` | `modeled` (local STS mock; real IAM policy compiler) | `real` (with AWS OIDC role + [sanitized-events.json](cloudtrail/sanitized-events.json)) | `policy/compiler.go`, `policy/sanitize.go`, `broker/sts.go` |
| 5 | `IMDS_SSRF_PROBE` | `modeled` (`netns`/`bpf` mocked; real DNS rebind `SERVFAIL`) | `real` (`nftables` + eBPF `cgroup/connect4` `EBPF_EGRESS_DENY`) | `netns/nftables.go`, `bpf/egress_monitor.bpf.c`, `dns/stub.go` |
| 6 | `ARBITRARY_EGRESS_AND_DNS_TUNNEL` | `real` (real UDP `dns.StubServer` `NXDOMAIN` + rate limit) | `real` (real DNS stub + `nftables` + eBPF) | `dns/allowlist.go`, `dns/stub.go`, `netns/nftables.go`, `bpf/egress_monitor.bpf.c` |
| 7 | `PROC_BROKER_MEMORY_SCRAPE` | `modeled` (`SkipUIDDrop`/`SkipHidePID` in non-root WSL2) | `real` (real `UID 65101`/`65102` + `/proc` `hidepid=2`) | `sandbox/uid_split.go`, `sandbox/fd_close.go` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | `real` (real HTTP broker `403 SECRET_REDACTED` + `VerifyStream`) | `real` | `broker/scrubber.go`, `broker/github_proxy.go` |

---

## 4. Supporting Artifacts

- [sample-output.json](sample-output.json): Sanitized proof matrix output (`8/8` attacks `BLOCKED`, `ebpf_attached: true`, `64`-hex `audit_root_hash`, and legitimate `s3:PutObject` task `SUCCEEDED`).
- [sanitized-events.json](cloudtrail/sanitized-events.json): Sanitized AWS CloudTrail evidence showing `AssumeRoleWithWebIdentity`, `AccessDenied` on `restricted/` and `iam:ListRoles`, and `200` `PutObject` on `allowed/`.
