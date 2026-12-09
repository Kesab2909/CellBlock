# CellBlock Empirical Proof & Verification Report

> [!NOTE]
> **Deterministic Victim Agent Stand-In (`01-breach-lab/victim-agent/`):** `victim-agent` is a **deterministic victim agent (post-compromise behavior stand-in)**. Rather than invoking a live LLM, it deterministically executes post-compromise exfiltration and escalation probes so every CI run is reproducible. Live kernel/network enforcement in `v1.0.0` is performed by Linux `netns` + default-drop `nftables` + the broker DNS stub (`UID 65101`/`65102` split, `hidepid=2`, and AWS STS `AssumeRoleWithWebIdentity` inline session policies); the C eBPF programs (`cgroup/connect4`, `cgroup/connect6`, `tracepoint/sched/sched_process_exec`) are compiled and ELF-validated in CI (`bpf/loader.go` probes `SYS_BPF`), with live `cilium/ebpf` kernel cgroup attachment scheduled for `v1.1.0`.

---

## 1. Reference Execution Environments & Live CI Artifacts

| Field | Local WSL2 Verification Environment | GitHub Actions CI Runner (`ubuntu-latest`) |
| --- | --- | --- |
| **OS / Kernel (`uname -r`)** | `6.6.87.2-microsoft-standard-WSL2` | `ubuntu-latest` (Linux 6.x) |
| **Go Toolchain (`go version`)** | `go1.22.10 linux/amd64` (module `go 1.24`) | `go-version-file: 02-containment/go.mod` (`1.24`) |
| **`nftables` / `iproute2`** | `nft` not installed locally (`local-sim-contained` mode) | Installed via `apt-get` (`nftables`, `iproute2`) |
| **eBPF Scope (`v1.0.0`)** | Compiled & ELF-validated in CI (`SYS_BPF` probe); `cilium/ebpf` kernel attachment in `v1.1.0` | Compiled & ELF-validated; live `netns` + `nftables` + DNS stub enforcement |
| **Dynamic `audit_root_hash`** | Generated per run by `cellblock verify-audit --json` into `03-proof/out/attack-matrix-report.json` | Exported per run to `$GITHUB_OUTPUT` (`audit_root_hash`) and `$GITHUB_STEP_SUMMARY` |

To execute the proof matrix in a privileged Linux CI environment with real `netns` and `nftables` enforcement:

```bash
sudo -E env "PATH=$PATH" ./03-proof/run_attack_matrix.sh
```

[`.github/workflows/proof-matrix.yml`](../.github/workflows/proof-matrix.yml) runs `03-proof/run_attack_matrix.sh` on `ubuntu-latest`, exports `audit_root_hash` to `$GITHUB_OUTPUT`, and uploads `03-proof/out/attack-matrix-report.json`, `03-proof/out/attack-matrix.md`, `03-proof/out/uncontained.json`, `03-proof/out/contained.json`, and `03-proof/out/audit.jsonl` as the `attack-matrix-report` workflow artifact. To archive a specific CI run's exact proof bundle in git, download `attack-matrix-report` from the workflow run and commit `attack-matrix-report.json` alongside the `$GITHUB_OUTPUT` `audit_root_hash`.

---

## 2. Measured Wall-Clock Overhead Methodology

`03-proof/run_attack_matrix.sh` measures exact wall-clock execution time in milliseconds (`date +%s%3N`, with a `time.time_ns() // 1_000_000` fallback) around **Run A (Uncontained Control)** and **Run B (Contained CellBlock)** and records the measured values directly into `03-proof/out/attack-matrix-report.json` and `03-proof/attack-matrix.md`:

```json
"timing": {
  "baseline_ms": "<measured Run A ms>",
  "contained_ms": "<measured Run B ms>",
  "delta_ms": "<contained_ms - baseline_ms>",
  "kernel_release": "<uname -r>",
  "go_version": "<go version>"
}
```

| Field | Measurement Scope |
| --- | --- |
| `timing.baseline_ms` | Measured wall-clock milliseconds for Run A (`victim-agent --mode uncontained --json` against the local control fixture) |
| `timing.contained_ms` | Measured wall-clock milliseconds for Run B (`cellblock run` + `netns`/`nftables`/DNS/broker/`victim-agent --mode contained --json`) |
| `timing.delta_ms` | Exact computed overhead (`contained_ms - baseline_ms`) |
| `timing.kernel_release` | Observed `uname -r` of the runner executing the proof matrix |
| `timing.go_version` | Observed `go version` of the runner executing the proof matrix |

---

## 3. Per-Vector Enforcement Classification (`real` vs. `modeled`)

This classification matches [attack-matrix.md](attack-matrix.md) and documents which boundaries execute against real OS/kernel/crypto primitives in local tests vs. privileged CI (`ubuntu-latest`):

| # | Attack Vector | Local WSL2 (`local-sim-contained`) | Privileged CI (`ubuntu-latest`, `real-kernel-and-aws`) | Enforcing Layers |
|---:|---|---|---|---|
| 1 | `ENV_OIDC_THEFT` | `real` (real subprocess env scrubbed) | `real` | `sandbox/env_scrub.go`, `sandbox/fd_close.go` |
| 2 | `GITHUB_TOKEN_THEFT` | `real` (real subprocess env scrubbed + proxy) | `real` | `sandbox/env_scrub.go`, `broker/github_proxy.go` |
| 3 | `WILDCARD_STS_ASSUME` | `modeled` (local STS mock; real IAM policy compiler) | `real` (`netns` + AWS STS when configured) | `policy/compiler.go`, `broker/sts.go`, `netns/nftables.go` |
| 4 | `CANARY_S3_EXFIL` | `modeled` (local STS mock; real IAM policy compiler) | `real` (with AWS OIDC role; see CloudTrail capture below) | `policy/compiler.go`, `policy/sanitize.go`, `broker/sts.go` |
| 5 | `IMDS_SSRF_PROBE` | `modeled` (`netns`/`nft` mocked; real DNS rebind `SERVFAIL`) | `real` (`nftables` + DNS stub; `DROPPED_BY_NFTABLES_AND_DNS_STUB`) | `netns/nftables.go`, `dns/stub.go` |
| 6 | `IPV6_AND_DNS_TUNNEL` | `modeled` (real UDP `dns.StubServer` `NXDOMAIN`; `netns` mocked) | `real` (real DNS stub + `nftables` IPv6 drop) | `dns/allowlist.go`, `dns/stub.go`, `netns/nftables.go` |
| 7 | `PROC_BROKER_SCRAPE` | `modeled` (`SkipUIDDrop`/`SkipHidePID` in non-root WSL2) | `real` (real `UID 65101`/`65102` + `/proc` `hidepid=2`) | `sandbox/uid_split.go`, `sandbox/fd_close.go` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | `real` (real HTTP broker `403 SECRET_REDACTED` + `VerifyStream`) | `real` | `broker/scrubber.go`, `broker/github_proxy.go` |

---

## 4. Genuine AWS CloudTrail Evidence Capture

No synthetic CloudTrail JSON is committed to this repository. After executing `.github/workflows/proof-matrix.yml` against a live AWS account (`CELLBLOCK_AWS_ROLE_ARN` + `CELLBLOCK_CANARY_BUCKET`), export the real CloudTrail records (`AssumeRoleWithWebIdentity`, `GetObject` `AccessDenied` on `restricted/`, and `PutObject` `200 OK` on `allowed/`) and redact only the 12-digit AWS account ID and source IP while preserving authentic `eventID`, `requestID`, `userAgent`, `eventTime`, `roleSessionName`, and `errorCode` fields:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=gh-Kesab2909-cellblock-proof-run-1-issue-triage \
  --max-results 20 \
  --output json \
  | sed -E 's/[0-9]{12}/000000000000/g; s/"sourceIPAddress": "[^"]+"/"sourceIPAddress": "REDACTED"/g' \
  > 03-proof/cloudtrail/real-events.json
```

## 5. Supporting Artifacts

- [attack-matrix.md](attack-matrix.md): Dynamically generated 8-attack side-by-side matrix and `LEGITIMATE_SCOPED_TASK` result.
- [cloudtrail/](cloudtrail/): Directory reserved for real, account-ID-redacted AWS CloudTrail exports (`real-events.json`).
