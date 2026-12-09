# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `v1.0.x` | Yes |
| `< v1.0.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use GitHub's private vulnerability reporting ("Report a vulnerability" under the **Security** tab of `Kesab2909/cellblock`).

Please include:
- A clear description of the vulnerability and affected component (`policy`, `netns`, `bpf`, `dns`, `broker`, `sandbox`, `telemetry`, or `terraform`).
- Reproduction steps, proof-of-concept `cage.yml` or payload, and expected vs. observed behavior.

### Disclosure Timeline
- **Acknowledgement:** Within 72 hours of submission.
- **Triage & Assessment:** Within 7 days.
- **Fix & Coordinated Disclosure:** Targeted within 30 days for confirmed high/critical containment bypasses.

## Scope & Threat-Model Boundaries

### In Scope
- Bypasses of `cage.yml` policy validation or STS inline policy scoping (`02-containment/policy/`).
- Broker authentication bypasses, secret-scanner evasions on `/github/comment`, or OIDC/STS credential leaks (`02-containment/broker/`).
- Network namespace, `nftables`, eBPF `cgroup/connect4`/`connect6`, or DNS stub allowlist/rebind bypasses (`02-containment/netns/`, `bpf/`, `dns/`).
- UID `65101`/`65102` privilege-separation, `FD_CLOEXEC`, or environment-scrubbing escapes (`02-containment/sandbox/`).
- Tamper-evident hash-chain or secret-leak verification bypasses (`02-containment/telemetry/`).

### Out of Scope
- Host Linux kernel zero-day vulnerabilities (documented as requiring microVM isolation in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- Non-secret data exfiltration over explicitly allowlisted endpoints or domains.
- Malicious or poisoned source code patches authored by an agent prior to human code review.
- Findings in `01-breach-lab/victim-agent/`, which is an intentional deterministic stand-in used for proof verification.
