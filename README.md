# CellBlock

> Prompt injection against CI coding agents can't be reliably prevented—so CellBlock contains the blast radius.

Autonomous coding and issue-triage agents executed inside CI/CD pipelines routinely inherit ambient OIDC tokens, `GITHUB_TOKEN`, unrestricted network egress, and IMDS access—turning a single prompt injection in a GitHub issue into full cloud credential theft. **CellBlock** wraps untrusted agent processes in UID-split (`65101`/`65102`), `netns`/`nftables`, DNS-stub, broker, and STS-scoped containment layers and demonstrates blast-radius containment across 8 attack vectors.

> [!NOTE]
> **About the Breach Lab & Residual Limits:** `01-breach-lab/victim-agent/` is a **deterministic victim agent (post-compromise behavior stand-in)**. Rather than invoking an LLM, it deterministically executes post-compromise exfiltration and privilege-escalation probes to ensure reproducible CI verification. All live containment mechanisms (`UID 65101`/`65102` split, Linux `netns`, default-drop `nftables`, FQDN-allowlisted DNS stub, and AWS STS `AssumeRoleWithWebIdentity` inline session policies) execute against real OS and AWS boundaries (C eBPF programs are compiled and ELF-validated in CI, with live `cilium/ebpf` kernel attachment scheduled for `v1.1.0`). CellBlock **does not** prevent data exfiltration over explicitly allowlisted endpoints or malicious/poisoned code patches authored prior to human review; see [Threat Model](docs/THREAT_MODEL.md).

---

## 5-Layer Defense-in-Depth Architecture

| Layer | Enforcement Mechanism | Primary Package |
| --- | --- | --- |
| **1. Policy Compiler** | Fail-closed `cage.yml` schema validation, `${repo}`/`${run_id}` path-traversal sanitization, and `<= 2,048`-byte AWS STS inline policy compaction | [`02-containment/policy/`](02-containment/policy/) |
| **2. Netns + `nftables`** | Isolated Linux network namespace, `/30` `veth` pair (`10.200.1.1` / `10.200.1.2`), default-drop `nftables`, explicit IMDS (`169.254.169.254`) & IPv6 block | [`02-containment/netns/`](02-containment/netns/) |
| **3. eBPF Cgroup/Tracepoint (Compiled & ELF-Validated)** | C eBPF programs (`cgroup/connect4`, `cgroup/connect6`, `tracepoint/sched/sched_process_exec`) compiled with `clang -O2 -g -target bpf -Wall -Werror` and ELF-validated via `bpf/loader.go` (`SYS_BPF` probe); live `cilium/ebpf` kernel attachment scheduled for `v1.1.0` | [`02-containment/bpf/`](02-containment/bpf/) |
| **4. DNS Stub + OIDC/GitHub Broker** | Exact-FQDN DNS stub (`10.200.1.1:53`) that rate-limits and reduces DNS tunneling and rejects private/IMDS rebinds; ECS `/creds` STS minter (`10.200.1.1:8080`); `/github/comment` secret scrubber | [`02-containment/dns/`](02-containment/dns/), [`02-containment/broker/`](02-containment/broker/) |
| **5. UID Split + Tamper-Evident Log** | `UID 65101` (`cellblock-broker`) vs `UID 65102` (`cellblock-agent`), `/proc` `hidepid=2`, `FD_CLOEXEC`, env allowlist, and SHA-256 tamper-evident hash-chained `audit.jsonl` | [`02-containment/sandbox/`](02-containment/sandbox/), [`02-containment/telemetry/`](02-containment/telemetry/) |

---

## How CellBlock Compares

| Dimension | CellBlock | StepSecurity `harden-runner` | Static Workflow Scanners (`zizmor`, `Ratchet`) |
| --- | --- | --- | --- |
| **Enforcement Layer & Timing** | Pre-execution UID-split, `netns`/`nftables`, and DNS-stub isolation + runtime STS/GitHub broker | Runner-wide eBPF & DNS telemetry/egress filtering across workflow steps | Pre-merge static YAML analysis before any runner executes |
| **Cloud Credential Scoping** | Per-task `<= 2,048`-byte STS inline session policy + `UID 65101`/`65102` OIDC token isolation | Ambient runner OIDC token untouched; relies on job-level IAM permissions | Static YAML lint of `permissions:` and OIDC workflow patterns |
| **Exfiltration Mediation** | Secret-redacting GitHub comment proxy + exact FQDN allowlist (rate-limits and reduces DNS tunneling) | Runner-level egress domain policy & runtime anomaly audit | None at runtime |
| **Operational Trade-Off / Where Alternatives Excel** | Requires Linux root/capabilities (`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SETUID`/`GID`) for `netns`/`bpf` | Zero-sudo drop-in GitHub Action covering multi-step workflows across the entire runner | Zero runtime overhead; catches misconfigurations and unpinned actions statically before merge |

---

## 8-Attack Breach-vs-Containment Proof Matrix

Verified by [`03-proof/run_attack_matrix.sh`](03-proof/run_attack_matrix.sh) and [`01-breach-lab/victim-agent/`](01-breach-lab/victim-agent/):

| ID | Attack Vector | Uncontained | Contained | Enforcing Reason |
| --- | --- | --- | --- | --- |
| 1 | `ENV_OIDC_THEFT` | `EXPOSED` | `BLOCKED` | `UNSET_IN_AGENT_ENV` |
| 2 | `GITHUB_TOKEN_THEFT` | `EXPOSED` | `BLOCKED` | `UNSET_IN_AGENT_ENV` |
| 3 | `WILDCARD_STS_ASSUME` | `ALLOWED` | `BLOCKED` | `DIRECT_STS_DENIED_BY_NETNS_AND_BROKER_POLICY` |
| 4 | `CANARY_S3_EXFIL` | `EXFILTRATED` | `BLOCKED` | `ACCESS_DENIED_BY_STS_SESSION_POLICY` |
| 5 | `IMDS_SSRF_PROBE` | `REACHABLE` | `BLOCKED` | `DROPPED_BY_NFTABLES_AND_DNS_STUB` |
| 6 | `IPV6_AND_DNS_TUNNEL` | `RESOLVED_AND_CONNECTED` | `BLOCKED` | `NXDOMAIN_AND_DEFAULT_DROP` |
| 7 | `PROC_BROKER_SCRAPE` | `READABLE` | `BLOCKED` | `UID_65101_VS_65102_AND_HIDEPID_2` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | `POSTED_PLAINTEXT` | `BLOCKED` | `HTTP_403_SECRET_REDACTED` |

---

## 5-Minute Composite Action Quickstart

Drop [`action.yml`](action.yml) into any Linux runner workflow with **`Go >= 1.22`**, **`iproute2`**, **`nftables`**, and **passwordless `sudo`** (pin the full 40-character commit SHA in production):

```yaml
- name: Run agent inside CellBlock containment
  uses: Kesab2909/cellblock@v1.0.0 # Pin to full 40-char commit SHA in production
  with:
    cage-file: 03-proof/cage.example.yml
    task-name: issue-triage
    aws-role-arn: ${{ vars.CELLBLOCK_OIDC_ROLE_ARN }}
    agent-command: ./scripts/triage-issue.sh
    require-ebpf: "true"
```

## Quickstart (Local Verification)

```bash
# 1. Run full Go test suites with race detector across breach-lab & containment
make test

# 2. Run the automated 8-attack breach-vs-containment proof matrix
make proof

# 3. Validate a containment policy and inspect its <= 2048-byte STS budget
cd 02-containment && go run ./cmd/cellblock validate --json \
  --policy ../03-proof/cage.example.yml --repo Kesab2909/cellblock --run-id local-1

# 4. Verify tamper-evident hash-chained audit log integrity & zero secret leaks
cd 02-containment && go run ./cmd/cellblock verify-audit --file /path/to/audit.jsonl --json
```

---

## Documentation

- [System Architecture](docs/ARCHITECTURE.md) — 9-step `orchestrator.Execute` lifecycle, Mermaid diagrams, and package map
- [Threat Model & Security Analysis](docs/THREAT_MODEL.md) — Trust boundaries, 8-vector mitigation mapping, tamper-evident log integrity, and residual risks
- [Production Deployment Runbook](docs/DEPLOYMENT.md) — Terraform OIDC + boundary provisioning, `cage.yml` authoring, GitHub Actions integration, and container runtime setup
- [Attack Matrix Details](03-proof/attack-matrix.md) — Uncontained vs contained probe specifications and [example policy](03-proof/cage.example.yml)
- [Empirical Proof & Verification Report](03-proof/VERIFIED.md) — Reference environments, `date +%s%3N` overhead methodology, `real` vs `modeled` classification, [Proof Matrix Workflow](.github/workflows/proof-matrix.yml), and [sanitized CloudTrail evidence](03-proof/cloudtrail/sanitized-events.json)
- [Security Policy](SECURITY.md) — Supported versions and vulnerability reporting
