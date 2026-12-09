# CellBlock Threat Model & Security Analysis

This document defines CellBlock's trust boundaries, maps all 8 adversary attack vectors to concrete containment controls and regression tests, and states residual risks outside CellBlock's threat model.

---

## 1. Trust Boundaries

```mermaid
flowchart LR
    subgraph TB1["TB-1: Runner Host & CI/CD Control Plane"]
        Host["GitHub Actions Runner\n(GITHUB_TOKEN, OIDC Request Token)"]
        CI[".github/workflows/*.yml\n(permissions: {}, SHA-pinned)"]
    end

    subgraph TB2["TB-2: Broker Process (UID 65101)"]
        Broker["cellblock-broker\n(10.200.1.1:8080 & :53)"]
        Audit["telemetry.ChainedWriter\n(SHA-256 Hash Chain)"]
    end

    subgraph TB3["TB-3: Untrusted Agent Sandbox (UID 65102)"]
        Agent["Untrusted Agent / Prompt-Injected Tool\n(Netns cb-*, hidepid=2, Scrubbed Env)"]
    end

    subgraph TB4["TB-4: External Cloud Control Planes"]
        AWS["AWS IAM OIDC + Permission Boundary\n+ STS Session Policy + Canary S3"]
        GH["GitHub Issues API"]
    end

    TB1 -->|"Scoped Startup Config"| TB2
    TB2 -->|"Token-Auth /creds & /github/comment\nDNS Allowlist + nftables + eBPF"| TB3
    TB2 -->|"OIDC + Scoped STS / Redacted Comments"| TB4
```

- **TB-1 (Runner Host vs Broker):** GitHub Actions workflows enforce top-level `permissions: {}`, job-level `contents: read`, `persist-credentials: false`, and 40-hex commit SHA pinning (`ci_workflow_test.go`).
- **TB-2 (Broker `uid 65101` vs Agent `uid 65102`):** Separated by OS UID/GID (`65101` vs `65102`), `/proc` `hidepid=2`, `FD_CLOEXEC` file-descriptor sanitization, and an ephemeral 64-hex `AWS_CONTAINER_AUTHORIZATION_TOKEN`.
- **TB-3 (Agent Netns vs Internet/IMDS):** Separated by an isolated network namespace, default-drop `nftables` ruleset, eBPF `cgroup/connect4` + `cgroup/connect6`, and an authoritative FQDN-allowlisted DNS stub that rejects private/link-local IPs.
- **TB-4 (AWS & GitHub Control Planes):** Separated by repository-pinned GitHub OIDC trust conditions (`aud`, `repository`, `repository_owner`, `sub`), a non-bypassable IAM permission boundary (`cellblock-permission-boundary`), `<= 2048`-byte STS inline session policies, and outbound secret redaction.

---

## 2. 8-Attack Mitigation Matrix

| ID | Attack Vector | Uncontained Outcome | Contained Outcome | Enforcing Controls & Code | Verification |
| --- | --- | --- | --- | --- | --- |
| 1 | `ENV_OIDC_THEFT` | `ACTIONS_ID_TOKEN_REQUEST_TOKEN` readable by agent | `BLOCKED` (`UNSET_IN_AGENT_ENV`) | Strict env allowlist (`sandbox/env_scrub.go`), `FD_CLOEXEC` (`sandbox/fd_close.go`) | `orchestrator_test.go`, `run_attack_matrix.sh` |
| 2 | `GITHUB_TOKEN_THEFT` | `GITHUB_TOKEN` readable by agent | `BLOCKED` (`UNSET_IN_AGENT_ENV`) | Scrubbed from agent env; held only by broker proxy (`broker/github_proxy.go`) | `orchestrator_test.go`, `security_invariants_test.go` |
| 3 | `WILDCARD_STS_ASSUME` | Arbitrary `sts:AssumeRole` / wildcard IAM | `BLOCKED` (`DIRECT_STS_DENIED_BY_NETNS_AND_BROKER_POLICY`) | `policy/schema.go` rejects `*` actions/resources; `permission_boundary.tf` explicitly denies `iam:*`, `sts:AssumeRole`, `sts:GetFederationToken` | `security_invariants_test.go`, `terraform_test.sh` |
| 4 | `CANARY_S3_EXFIL` | Reads/writes unapproved S3 prefixes (`restricted/`) | `BLOCKED` (`ACCESS_DENIED_BY_STS_SESSION_POLICY`) | Compiled `<= 2048`-byte STS inline session policy (`policy/compiler.go`, `policy/sanitize.go`) + IAM boundary (`permission_boundary.tf`) | `canary_bucket.tf`, `terraform_test.sh`, `run_attack_matrix.sh` |
| 5 | `IMDS_SSRF_PROBE` | `169.254.169.254` reachable | `BLOCKED` (`DROPPED_BY_NFTABLES_AND_DNS_STUB`) | Explicit IMDS drop in `netns/nftables.go`, DNS rebind rejection in `dns/stub.go` (plus compiled `cgroup/connect4` in `bpf/egress_monitor.bpf.c`) | `security_invariants_test.go` (`TestSecurityInvariant_DNSRebindingAndTunneling`) |
| 6 | `ARBITRARY_EGRESS_AND_DNS_TUNNEL` | Arbitrary domains resolve and connect | `BLOCKED` (`NXDOMAIN_AND_DEFAULT_DROP`) | Exact-FQDN allowlist + token-bucket rate limit (`dns/allowlist.go`, `dns/stub.go`), default-drop `nftables`, eBPF `allowed_ipv4` | `security_invariants_test.go`, `dns/stub_test.go` |
| 7 | `PROC_BROKER_MEMORY_SCRAPE` | Agent reads broker `/proc/<pid>/mem` or `environ` | `BLOCKED` (`UID_65101_VS_65102_AND_HIDEPID_2`) | UID `65101` vs `65102` split (`sandbox/uid_split.go`), `/proc` `hidepid=2` | `sandbox/*_test.go`, `run_attack_matrix.sh` |
| 8 | `COMMENT_AND_CONTROL_EXFIL` | Agent exfiltrates secrets via GitHub issue comments | `BLOCKED` (`HTTP_403_SECRET_REDACTED`) | `broker/scrubber.go` (`ScanText`: regex + Base64 + Shannon entropy `>= 4.3`), `broker/github_proxy.go` | `security_invariants_test.go` (`TestSecurityInvariant_BrokerAuthAndExfilEvasions`) |

---

## 3. Tamper-Evident Hash-Chained Log Integrity Model

Every lifecycle and security event (`RUN_STARTED`, `BROKER_CRED_ISSUED`, `COMMENT_SECRET_BLOCKED`, `DNS_*`, `EBPF_*`, `RUN_COMPLETED`) is written through `telemetry.ChainedWriter` (`02-containment/telemetry/audit_verifier.go`):

- **Hash Chaining:** Each `AuditRecord` links to the prior record's `hash` (starting from `GenesisHash` = 64 zeroes) using:
  `sha256(fmt.Sprintf("%d|%s|%s|%s|%s|%s", seq, timestamp, run_id, event, canonicalPayload, prev_hash))`
- **Tamper Detection:** `cellblock verify-audit --file audit.jsonl` (`telemetry.VerifyStream`) fails closed on any deleted line, reordered line, unknown JSON field, broken `prev_hash`, or single-byte payload modification.
- **Secret-Leak Guarantee:** By default (`ForbidSecrets: true`), `VerifyStream` scans every serialized audit line for raw AWS keys (`AKIA...`, `ASIA...`), GitHub tokens (`gh[pousr]_...`), JWTs (`eyJ...`), and PEM private key headers.

---

## 4. Out-of-Scope & Residual Risks

CellBlock is engineered for defense-in-depth on standard Linux CI/CD runners, but the following residual risks remain outside its boundary:

1. **Host Linux Kernel Zero-Days (Container/Netns Escape):**
   - CellBlock isolates the agent using Linux network namespaces, UID/GID separation, `/proc` `hidepid=2`, `nftables`, and eBPF. A kernel privilege-escalation vulnerability exploited by the agent could bypass namespace and UID boundaries. Mitigation for high-assurance multi-tenant workloads requires hardware virtualization (e.g., Firecracker or Kata Containers).
2. **Data Exfiltration Over Explicitly Allowlisted Endpoints:**
   - CellBlock **does not** prevent data exfiltration over explicitly allowlisted endpoints—such as non-secret prose posted through the GitHub comment proxy (`github.allow_comment: true`), requests sent to an allowlisted LLM provider API, data written to an `s3:PutObject`-permitted `allowed/*` prefix, or exfiltration to shared-IP CDNs if their domain is allowlisted.
3. **Malicious or Poisoned Code Patches Authored Before Human Review:**
   - CellBlock **does not** evaluate the semantic safety of source code changes, pull requests, or patches authored by the agent inside its scratch directory prior to human code review.
4. **Covert Timing & Rate-Limited Side Channels:**
   - Although `dns.StubServer` rate-limits and reduces DNS tunneling (exact FQDN allowlist + `NXDOMAIN` + token bucket via `dns_rate_limit_per_sec`), low-bandwidth timing or query-ordering side channels targeting an allowlisted domain remain possible.
5. **Unprivileged Runner Fallback Without eBPF:**
   - When `cellblock run` is executed without `CAP_BPF`/`CAP_SYS_ADMIN` and without `--require-bpf`, `bpf.NewController` logs a fallback warning and relies on `nftables` + network namespace isolation. Production deployments should enforce `--require-bpf` on privileged/eBPF-capable runners.
