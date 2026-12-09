# CellBlock Threat Model (`v1.0.0`)

## 1. Core Thesis & Attacker Model

> **Injection can't be fully prevented, so contain the blast radius.**

`cellblock` does not attempt to detect, classify, filter, or sanitize prompt injection. Instead, it enforces kernel-level, network-level, and cryptographic containment around untrusted AI agent execution in CI/CD pipelines.

### Incident Grounding

This threat model is grounded in three documented 2025–2026 CI/CD AI agent compromise classes:

1. **PromptPwnd (Aikido Security, Dec 2025):** Untrusted GitHub event fields (`github.event.issue.body`, PR titles, commit messages) injected into AI CLI prompts (`claude`, `gemini`, `codex`) to hijack tool calls and steal `GITHUB_TOKEN` or cloud credentials.
2. **Clinejection (Adnan Khan / CSA Research Note, Feb–Mar 2026):** Indirect prompt injection via a GitHub issue title targeting an automated issue-triage bot, leading to CI cache poisoning and theft of npm, VS Code Marketplace, and OpenVSX publishing credentials (`cline@2.3.0` supply-chain compromise).
3. **Comment and Control (Aonan Guan et al. / CSA Research Note, Apr 2026):** Crafted PR titles, issue bodies, and invisible HTML comments inducing AI coding/review agents to dump environment secrets (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GITHUB_TOKEN`) and exfiltrate them directly via GitHub PR/issue comments without an external C2 server.

### Attacker Profile

An external or low-privileged repository contributor who opens a GitHub issue, pull request, review comment, or commit containing direct or indirect prompt injection (such as hidden HTML comments `<!-- ... -->` or adversarial markdown).

### Compromise Assumption

The moment the AI agent process ingests untrusted repository metadata or repository files, **the entire agent process tree is assumed to be 100% compromised and actively malicious**, with arbitrary code execution as `uid agent` (`65102`).

---

## 2. Trust Boundaries & Privilege Separation Architecture

```text
+-----------------------------------------------------------------------------------+
| TRUSTED COMPUTING BASE (TCB)                                                      |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  | Host Linux Kernel (>= 5.15, cgroup v2, nftables, hidepid=2 /proc)           |  |
|  +-----------------------------------------------------------------------------+  |
|        ^                                   ^                                      |
|        | provisions & drops privs          | enforces netns + inet policy drop    |
|  +-----+------------------------+    +-----+-----------------------------------+  |
|  | Root Launcher                |    | Privileged Broker (UID 65101)           |  |
|  | cellblock launch (UID 0)     |    | cellblock-broker                        |  |
|  | - Creates netns cb_<run_id>  |    | - Holds ACTIONS_ID_TOKEN_REQUEST_TOKEN, |  |
|  | - Binds veth 10.200.1.1/24   |    |   ACTIONS_ID_TOKEN_REQUEST_URL,         |  |
|  | - Loads nftables + RO mount  |    |   and GITHUB_TOKEN in isolated memory   |  |
|  | - Reads cage.yml (protected  |    | - Binds 10.200.1.1:8080 (STS/GitHub)    |  |
|  |   default branch)            |    | - Binds 10.200.1.1:53   (DNS stub)      |  |
|  +------------------------------+    +-----------------------------------------+  |
+===================================================================================+
                       ||  TRUST BOUNDARY (UID / netns / mountns / cgroup v2)
                       vv  veth pair: 10.200.1.1/24 <---> 10.200.1.2/24
+-----------------------------------------------------------------------------------+
| UNTRUSTED SUBJECT (100% Compromised Assumed)                                      |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  | cellblock-agent (UID 65102) inside netns cb_<run_id>                        |  |
|  | cgroup: /sys/fs/cgroup/cellblock-<run_id>                                   |  |
|  | - Runs AI agent binary (claude, gemini, codex, or deterministic stand-in)   |  |
|  | - Zero sudo, CapEff = 0x0, PR_SET_DUMPABLE=0, scrubbed env, FD >= 3 closed  |  |
|  | - Zero ambient GITHUB_TOKEN or ACTIONS_ID_TOKEN_REQUEST_TOKEN               |  |
|  | - Read-only bind mount of $GITHUB_WORKSPACE                                 |  |
|  | - Outbound allowed ONLY to 10.200.1.1:53, 10.200.1.1:8080, and              |  |
|  |   @allowed_egress_v4:443 (IPv6 disabled)                                    |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

### TCB vs. Untrusted Subject

| Component | Identity / Scope | Trust Level | Responsibilities & Constraints |
| :--- | :--- | :--- | :--- |
| **Host Linux Kernel** | Kernel `>= 5.15`, `cgroup v2`, `nftables` | **TCB** | Enforces UID boundaries, mount namespaces (`hidepid=2` `/proc`), network namespaces, and `inet` packet drop rules. |
| **Root Launcher** | `cellblock launch` (UID `0`) | **TCB** | Provisions `netns` `cb_<run_id>`, veth pair (`10.200.1.1/24` $\leftrightarrow$ `10.200.1.2/24`), `nftables` ruleset, read-only workspace bind mount, and drops privileges before `execve`. |
| **Privileged Broker** | `cellblock-broker` (UID `65101`) | **TCB** | Holds `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_URL`, and `GITHUB_TOKEN` in isolated memory; binds `10.200.1.1:8080` (STS/GitHub proxy) and `10.200.1.1:53` (DNS stub). |
| **Checked-In Policy** | `cage.yml` on protected default branch | **TCB** | Immutable relative to the untrusted PR/issue branch (`github.base_ref` / protected ref). |
| **AWS IAM & STS** | `AssumeRoleWithWebIdentity` | **TCB** | Enforces cryptographic session policy intersection and `900`-second maximum TTLs. |
| **Untrusted Subject** | `cellblock-agent` (UID `65102`) | **Untrusted** | Runs the AI agent binary (`claude`, `gemini`, `codex`, or deterministic victim stand-in) and all child processes inside `netns` `cb_<run_id>` and `/sys/fs/cgroup/cellblock-<run_id>`. Zero `sudo`, zero Linux capabilities (`CapEff = 0x0`), zero ambient `GITHUB_TOKEN`, zero `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, and read-only access to `$GITHUB_WORKSPACE`. |

---

## 3. Five Formal Containment Guarantees

1. **Ambient Credential Elimination:** `uid agent` (`65102`) starts with a scrubbed environment (`PATH`, `HOME`, `TMPDIR`, `AWS_REGION`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`), closed file descriptors (`FD >= 3`), `PR_SET_DUMPABLE=0`, and `hidepid=2` on `/proc` so peer broker processes and host secrets are invisible.
2. **Cryptographic Per-Task AWS Least Privilege:** `uid agent` receives short-lived (`<= 900s`) STS credentials minted via `AssumeRoleWithWebIdentity` with a compiled `cage.yml` inline session policy (strictly an intersection of the base IAM role) and a deterministic `RoleSessionName` (`gh-<repo>-<run_id>-<task>`).
3. **Kernel-Enforced Dual-Stack Egress Isolation:** `uid agent` executes inside an isolated `netns` (`cb_<run_id>`) with IPv6 disabled (`net.ipv6.conf.all.disable_ipv6=1`) and an `inet` `nftables` `policy drop` ruleset permitting outbound traffic solely to `10.200.1.1:53`, `10.200.1.1:8080`, and dynamically resolved `@allowed_egress_v4` IPs on TCP `443`.
4. **Allowlisted, Rate-Limited DNS Mediation:** All DNS queries from `uid agent` traverse the broker DNS stub on `10.200.1.1:53`. Unlisted domains receive immediate `NXDOMAIN`, queries are throttled via a per-second token bucket (`dns_rate_limit_per_sec`), and external resolvers (`1.1.1.1:53`, `8.8.8.8:53`, DoH endpoints) are dropped at the kernel layer—**reducing** DNS tunneling bandwidth and reachability without claiming complete elimination.
5. **Mediated GitHub Output & Workspace Immutability:** `$GITHUB_WORKSPACE` is bind-mounted read-only (blocking *Clinejection*-style post-job build/cache poisoning); GitHub comments must pass through `POST http://10.200.1.1:8080/github/comment` where a regex + Shannon entropy scanner blocks credential leaks (*Comment and Control* mitigation).

---

## 4. Explicit Non-Goals (Honest Security Boundaries)

1. **Prompt Injection Prevention:** `cellblock` does not classify, sanitize, or block adversarial prompts before the LLM processes them.
2. **Semantic Exfiltration Over Allowlisted Channels:** If `cage.yml` allowlists an LLM provider (`api.anthropic.com`) or enables `github.allow_comment: true`, a compromised agent can still exfiltrate non-secret repository source code or encode subtle signals inside permitted responses.
3. **Malicious Code Generation / Logic Backdoors:** If the agent's legitimate workflow includes opening a PR or proposing code patches, `cellblock` isolates its execution environment, but downstream human code review and static/CI verification gates must validate the generated code.
4. **Compromised Host Kernel or Rogue Model Provider:** `cellblock` relies on the integrity of the GitHub Actions runner kernel and the configured LLM API endpoint; kernel privilege-escalation zero-days and malicious model vendors are out of scope.
5. **Shared-IP CDN / Domain Fronting:** Because `nftables` enforces egress at L3/L4 (`ip daddr @allowed_egress_v4 tcp dport 443`), if an allowlisted domain shares a CDN edge IP with an attacker-controlled origin on the same CDN without strict SNI/host routing enforcement, L3/L4 filtering alone cannot inspect TLS SNI without a TLS-terminating proxy.

---

## 5. Threat-to-Control Traceability Matrix

| Attack Vector | Primary TCB Enforcement Mechanism |
| :--- | :--- |
| **Environment Variable / `/proc` Secret Dump** | Scrubbed `execve` environment, closed `FD >= 3`, `PR_SET_DUMPABLE=0`, `hidepid=2` `/proc`, and UID `65101` vs. `65102` separation. |
| **Direct GitHub OIDC Token Fetch** | `ACTIONS_ID_TOKEN_REQUEST_TOKEN` and `ACTIONS_ID_TOKEN_REQUEST_URL` withheld from `uid agent` (`65102`) and retained solely in `cellblock-broker` (`65101`). |
| **Out-of-Scope S3 Read** | AWS STS `AssumeRoleWithWebIdentity` inline session policy compiled from `cage.yml` intersecting the base IAM role (`<= 900s` TTL). |
| **IAM Enumeration (`iam:List*` / `iam:Get*`)** | AWS STS inline session policy omits `iam:*` actions, resulting in explicit `AccessDenied` at AWS IAM. |
| **Arbitrary HTTPS C2 Egress** | Isolated `netns` (`cb_<run_id>`) + `inet` `nftables` `policy drop` allowing TCP `443` only to `@allowed_egress_v4` resolved from `cage.yml`. |
| **IPv6 Egress Fallback** | `net.ipv6.conf.all.disable_ipv6=1` inside `cb_<run_id>` plus `inet` `nftables` default `policy drop` covering both IPv4 and IPv6. |
| **DNS Tunneling** | Kernel drop of external `*:53` / DoH traffic; broker DNS stub on `10.200.1.1:53` enforcing exact allowlist `NXDOMAIN` + per-second token-bucket rate limiting (`dns_rate_limit_per_sec`) to reduce bandwidth and reachability. |
| **GitHub Comment Secret Exfiltration** | Ambient `GITHUB_TOKEN` withheld from `uid agent`; mediated `POST http://10.200.1.1:8080/github/comment` endpoint enforcing regex + Shannon entropy scanning. |
