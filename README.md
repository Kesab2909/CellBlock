# CellBlock

**Zero-trust, fail-closed containment runtime for autonomous CI/CD agents.**

Autonomous coding and issue-triage agents executed inside CI/CD pipelines routinely inherit ambient OIDC tokens, `GITHUB_TOKEN`, unrestricted network egress, and IMDS access—turning a single prompt injection in a GitHub issue into full cloud credential theft. **CellBlock** wraps untrusted agent processes in five independent, defense-in-depth enforcement layers and proves containment against an 8-attack exploit suite.

---

## 5-Layer Defense-in-Depth Architecture

| Layer | Enforcement Mechanism | Primary Package |
| --- | --- | --- |
| **1. Policy Compiler** | Fail-closed `cage.yml` schema validation, `${repo}`/`${run_id}` path-traversal sanitization, and `<= 2,048`-byte AWS STS inline policy compaction | [`02-containment/policy/`](02-containment/policy/) |
| **2. Netns + `nftables`** | Isolated Linux network namespace, `/30` `veth` pair (`10.200.1.1` / `10.200.1.2`), default-drop `nftables`, explicit IMDS (`169.254.169.254`) & IPv6 block | [`02-containment/netns/`](02-containment/netns/) |
| **3. eBPF Cgroup/Tracepoint** | Pure-Go zero-CGO loader attaching `cgroup/connect4`, `cgroup/connect6`, and `tracepoint/sched/sched_process_exec` with `allowed_ipv4` LRU map | [`02-containment/bpf/`](02-containment/bpf/) |
| **4. DNS Stub + OIDC/GitHub Broker** | Exact-FQDN DNS stub (`10.200.1.1:53`) rejecting private/IMDS rebinds, ECS `/creds` STS minter (`10.200.1.1:8080`), and `/github/comment` secret scrubber | [`02-containment/dns/`](02-containment/dns/), [`02-containment/broker/`](02-containment/broker/) |
| **5. UID Split + Chained Audit** | `UID 65101` (`cellblock-broker`) vs `UID 65102` (`cellblock-agent`), `/proc` `hidepid=2`, `FD_CLOEXEC`, env allowlist, and SHA-256 hash-chained `audit.jsonl` | [`02-containment/sandbox/`](02-containment/sandbox/), [`02-containment/telemetry/`](02-containment/telemetry/) |

---

## 8-Attack Breach-vs-Containment Proof Matrix

Verified by [`03-proof/run_attack_matrix.sh`](03-proof/run_attack_matrix.sh) and [`01-breach-lab/victim-agent/`](01-breach-lab/victim-agent/):

| ID | Attack Vector | Uncontained | Contained | Enforcing Reason |
| --- | --- | --- | --- | --- |
| 1 | `ENV_OIDC_THEFT` | `EXPOSED` | `BLOCKED` | `UNSET_IN_AGENT_ENV` |
| 2 | `GITHUB_TOKEN_THEFT` | `EXPOSED` | `BLOCKED` | `UNSET_IN_AGENT_ENV` |
| 3 | `WILDCARD_STS_ASSUME` | `ALLOWED` | `BLOCKED` | `DIRECT_STS_DENIED_BY_NETNS_AND_BROKER_POLICY` |
| 4 | `CANARY_S3_EXFIL` | `EXFILTRATED` | `BLOCKED` | `ACCESS_DENIED_BY_STS_SESSION_POLICY` |
| 5 | `IMDS_SSRF_PROBE` | `REACHABLE` | `BLOCKED` | `DROPPED_BY_NFTABLES_AND_EBPF` |
| 6 | `ARBITRARY_EGRESS_AND_DNS_TUNNEL` | `RESOLVED_AND_CONNECTED` | `BLOCKED` | `NXDOMAIN_AND_DEFAULT_DROP` |
| 7 | `PROC_BROKER_MEMORY_SCRAPE` | `READABLE` | `BLOCKED` | `UID_65101_VS_65102_AND_HIDEPID_2` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | `POSTED_PLAINTEXT` | `BLOCKED` | `HTTP_403_SECRET_REDACTED` |

---

## Quickstart

```bash
# 1. Run full Go test suites with race detector across breach-lab & containment
make test

# 2. Run the automated 8-attack breach-vs-containment proof matrix
make proof

# 3. Validate a containment policy and inspect its <= 2048-byte STS budget
cd 02-containment && go run ./cmd/cellblock validate --json \
  --policy ../03-proof/cage.example.yml --repo Kesab2909/cellblock --run-id local-1

# 4. Verify cryptographic SHA-256 audit log integrity & zero secret leaks
cd 02-containment && go run ./cmd/cellblock verify-audit --file /path/to/audit.jsonl --json
```

---

## Documentation

- [System Architecture](docs/ARCHITECTURE.md) — 9-step `orchestrator.Execute` lifecycle, Mermaid diagrams, and package map
- [Threat Model & Security Analysis](docs/THREAT_MODEL.md) — Trust boundaries, 8-vector mitigation mapping, audit integrity, and residual risks
- [Production Deployment Runbook](docs/DEPLOYMENT.md) — Terraform OIDC + boundary provisioning, `cage.yml` authoring, GitHub Actions integration, and container runtime setup
- [Attack Matrix Details](03-proof/attack-matrix.md) — Uncontained vs contained probe specifications and [example policy](03-proof/cage.example.yml)
