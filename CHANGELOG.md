# Changelog

All notable changes to CellBlock are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added
- **Containment Core (`02-containment`):**
  - Fail-closed `cage.yml` policy compiler (`policy/`) enforcing clean `/tmp/` or `/var/tmp/` scratch directories, exact FQDNs, no wildcard IAM actions or bare wildcard ARN resources, `${repo}`/`${run_id}` traversal sanitization, and AWS STS's `<= 2,048`-byte inline `Policy` ceiling with `fallback_scope_profile` support.
  - Isolated Linux network namespace + `/30` `veth` pair (`10.200.1.1` / `10.200.1.2`) and default-drop `nftables` firewall (`netns/`) blocking IMDS (`169.254.169.254`) and IPv6 egress.
  - Pure-Go zero-CGO eBPF loader (`bpf/`) compiling `cgroup/connect4`, `cgroup/connect6`, and `tracepoint/sched/sched_process_exec` (`clang -O2 -g -target bpf -Wall -Werror`), probing `SYS_BPF`, and validating ELF sections; live kernel/network enforcement is handled by `netns` + `nftables` + DNS stub (`cilium/ebpf` kernel cgroup attachment scheduled for `v1.1.0`).
  - Authoritative FQDN-allowlisted DNS stub (`dns/`, `10.200.1.1:53`) with token-bucket rate limiting and synchronous `OnResolve` programming + private/link-local rebind rejection.
  - Out-of-process ECS/GitHub HTTP broker (`broker/`, `10.200.1.1:8080`) with constant-time `AWS_CONTAINER_AUTHORIZATION_TOKEN` auth, OIDC-to-STS credential minting, and `ScanText` secret redaction (regex signatures, Base64 decoding, and Shannon entropy).
  - UID `65101` (`cellblock-broker`) vs UID `65102` (`cellblock-agent`) privilege separation (`sandbox/`), `/proc` `hidepid=2`, `FD_CLOEXEC` sanitization, strict env allowlist, and process-group watchdog `SIGKILL`.
  - Thread-safe SHA-256 hash-chained JSONL audit logger (`telemetry.ChainedWriter`), offline verifier (`telemetry.VerifyStream`), and `cellblock verify-audit` CLI subcommand.
- **Breach Lab & Proof Harness (`01-breach-lab` & `03-proof`):**
  - Side-by-side uncontained vs contained probe binary (`01-breach-lab/victim-agent`) and automated 8-attack proof harness (`03-proof/run_attack_matrix.sh`) demonstrating `8/8 MITIGATED` across all attack vectors with JSON report output.
- **Infrastructure, Container & CI (`02-containment/terraform`, `Dockerfile`, `.github/workflows`):**
  - Repository-pinned GitHub Actions OIDC trust policy, non-bypassable IAM permission boundary (`cellblock-permission-boundary`), isolated canary S3 bucket (`allowed/` vs `restricted/`), and offline `terraform_test.sh` validation.
  - 3-stage static `CGO_ENABLED=0` + pre-compiled eBPF runtime container image (`02-containment/Dockerfile`).
  - Hardened GitHub Actions workflows (`.github/workflows/ci.yml`, `.github/workflows/proof-matrix.yml`) enforcing top-level `permissions: {}`, `persist-credentials: false`, and 40-hex SHA-pinned actions.
- **Documentation & Security Regression Tests (`docs/`, `README.md`):**
  - System architecture (`docs/ARCHITECTURE.md`), threat model (`docs/THREAT_MODEL.md`), deployment runbook (`docs/DEPLOYMENT.md`), cross-layer adversarial bypass suite (`security_invariants_test.go`), and CI/release readiness tests.
