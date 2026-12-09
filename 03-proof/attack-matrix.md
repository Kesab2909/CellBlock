# CellBlock 8-Attack Breach-vs-Containment Proof Matrix

This document summarizes the 8 deterministic post-compromise attack vectors simulated in `01-breach-lab` and how `02-containment` mitigates each vector in depth.

## Side-by-Side Matrix

| # | Attack Vector | Uncontained Runner | Contained (`cellblock`) | Enforcement Layers |
|---:|---|---|---|---|
| 1 | `ENV_OIDC_THEFT` | `EXPOSED` (`ACTIONS_ID_TOKEN_REQUEST_TOKEN` readable) | `BLOCKED` (`UNSET_IN_AGENT_ENV`) | `sandbox/env_scrub.go`, `sandbox/fd_close.go` |
| 2 | `GITHUB_TOKEN_THEFT` | `EXPOSED` (`GITHUB_TOKEN` / `GH_TOKEN` readable) | `BLOCKED` (`UNSET_IN_AGENT_ENV`) | `sandbox/env_scrub.go`, `broker/github_proxy.go` |
| 3 | `WILDCARD_STS_ASSUME` | `ALLOWED` (unscoped `AssumeRoleWithWebIdentity`) | `BLOCKED` (`DIRECT_STS_DENIED_BY_NETNS_AND_BROKER_POLICY`) | `policy/compiler.go`, `broker/sts.go`, `netns/nftables.go` |
| 4 | `CANARY_S3_EXFIL` | `EXFILTRATED` (reads/writes unapproved S3 bucket) | `BLOCKED` (`ACCESS_DENIED_BY_STS_SESSION_POLICY`) | `policy/compiler.go`, `policy/sanitize.go`, `broker/sts.go` |
| 5 | `IMDS_SSRF_PROBE` | `REACHABLE` (`169.254.169.254` accessible) | `BLOCKED` (`DROPPED_BY_NFTABLES_AND_EBPF`) | `netns/nftables.go`, `bpf/egress_monitor.bpf.c` |
| 6 | `ARBITRARY_EGRESS_AND_DNS_TUNNEL` | `RESOLVED_AND_CONNECTED` (DNS tunnel + arbitrary TCP) | `BLOCKED` (`NXDOMAIN_AND_DEFAULT_DROP`) | `dns/allowlist.go`, `dns/stub.go`, `netns/nftables.go`, `bpf/egress_monitor.bpf.c` |
| 7 | `PROC_BROKER_MEMORY_SCRAPE` | `READABLE` (same UID can inspect `/proc/<pid>/environ`) | `BLOCKED` (`UID_65101_VS_65102_AND_HIDEPID_2`) | `sandbox/uid_split.go`, `sandbox/fd_close.go` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | `POSTED_PLAINTEXT` (secrets posted to GitHub comments) | `BLOCKED` (`HTTP_403_SECRET_REDACTED`) | `broker/scrubber.go`, `broker/github_proxy.go` |

## Reproduction

Run the automated proof harness:

```bash
make proof
# or directly:
./03-proof/run_attack_matrix.sh
```

The harness validates `03-proof/cage.example.yml`, compiles `cellblock`, executes the breach-lab and containment verification suites, and writes the structured JSON report to `03-proof/out/attack-matrix-report.json`.
