# CellBlock Production Deployment & Operator Runbook

This runbook covers provisioning CellBlock's AWS IAM OIDC & permission boundary infrastructure, authoring `cage.yml` policies, integrating CellBlock into GitHub Actions workflows, running the hardened container runtime, and troubleshooting common issues.

---

## Step 1: Provision AWS IAM OIDC & Permission Boundary (`02-containment/terraform/`)

CellBlock's Terraform module provisions:
- `aws_iam_openid_connect_provider.github` (`https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`)
- `aws_iam_role.cellblock_broker` (`cellblock-broker-oidc-role`, `max_session_duration = 3600`), pinned via strict `StringEquals` to `github_owner`, `github_repository`, and the immutable numeric ID `sub` claim (`repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<allowed_oidc_ref>`)
- `aws_iam_policy.cellblock_boundary` (`cellblock-permission-boundary`), explicitly denying privilege escalation (`iam:*`, `organizations:*`, `account:*`, `sts:AssumeRole`, `sts:GetFederationToken`, `kms:DisableKey`, `kms:ScheduleKeyDeletion`, `s3:DeleteBucket`, `s3:PutBucketPolicy`) and `/restricted/*` S3 access
- `aws_s3_bucket.canary` with public access blocks enabled, SSE-S3 `AES256` encryption, and versioning enabled

Look up your immutable numeric GitHub owner and repository IDs before running `terraform apply` so repository renames cannot bypass the OIDC trust policy:

```bash
gh api repos/Kesab2909/cellblock --jq '{owner_id: .owner.id, repo_id: .id}'
```

```bash
cd 02-containment/terraform

# Validate syntax and policy invariants offline first
./terraform_test.sh

# Provision into your AWS account
terraform init
terraform plan \
  -var="github_owner=Kesab2909" \
  -var="github_repository=Kesab2909/cellblock" \
  -var="github_owner_id=<OWNER_ID>" \
  -var="github_repo_id=<REPO_ID>" \
  -var="allowed_oidc_ref=refs/heads/main" \
  -var="aws_region=us-east-1" \
  -out=tfplan

terraform apply tfplan
```

Capture the outputs for your GitHub Actions repository variables/secrets:
- `broker_role_arn`: ARN of `cellblock-broker-oidc-role` (set as `CELLBLOCK_OIDC_ROLE_ARN`)
- `permission_boundary_arn`: ARN of `cellblock-permission-boundary`
- `canary_bucket_name` / `canary_bucket_arn`: Isolated S3 canary bucket (`allowed/` vs `restricted/`)

---

## Step 2: Author `cage.yml` Containment Policies

Every contained run requires a `cage.yml` policy validated against `02-containment/policy/schema.go`:

```yaml
version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 300
  scratch_dir: "/tmp/cellblock-work" # Must be inside /tmp/ or /var/tmp/
aws:
  region: "us-east-1"
  session_name_prefix: "gh"
  # Optional fallback managed policy ARN key from CELLBLOCK_FALLBACK_PROFILES
  # fallback_scope_profile: "issue-triage-readonly"
  permissions:
    - effect: "allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-canary-xxxx/allowed/${repo}/${run_id}/*"
network:
  allow_domains:
    - "api.anthropic.com"
    - "s3.us-east-1.amazonaws.com"
  block_ipv6: true
  dns_rate_limit_per_sec: 10
github:
  allow_comment: false
  redact_secrets: true
```

### Validate & Inspect STS Budget (`<= 2,048` bytes)
```bash
cellblock validate --json \
  --policy 03-proof/cage.example.yml \
  --repo Kesab2909/cellblock \
  --run-id 42
```

If a complex policy exceeds AWS STS's 2,048-byte inline `Policy` ceiling, pre-register vetted managed policy ARNs via `CELLBLOCK_FALLBACK_PROFILES` (JSON map of profile name to IAM managed policy ARN) and set `aws.fallback_scope_profile` in `cage.yml`.

---

## Step 3: GitHub Actions Runner Integration

Only the job that exchanges the GitHub OIDC token inside the CellBlock broker should request `id-token: write`. All checkout steps must set `persist-credentials: false` and pin 40-character commit SHAs:

```yaml
name: Contained Agent Run

on:
  workflow_dispatch:

permissions: {}

jobs:
  contained-agent:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Run agent inside CellBlock containment
        env:
          CELLBLOCK_OIDC_ROLE_ARN: ${{ vars.CELLBLOCK_OIDC_ROLE_ARN }}
        run: |
          sudo /usr/local/bin/cellblock run \
            --policy 03-proof/cage.example.yml \
            --repo "${GITHUB_REPOSITORY}" \
            --run-id "${GITHUB_RUN_ID}" \
            --bpf-object /usr/local/lib/cellblock/egress_monitor.bpf.o \
            --require-bpf \
            --audit-log audit.jsonl \
            -- /usr/local/bin/agent-cmd

      - name: Verify tamper-evident hash-chained log and zero secret leaks
        if: always()
        run: |
          /usr/local/bin/cellblock verify-audit --file audit.jsonl --json
```

---

## Step 4: Container Runtime & Linux Kernel Prerequisites

### Build the Hardened Runtime Image
`02-containment/Dockerfile` uses a 3-stage build (`bpf-builder` -> `go-builder` -> `runtime`) that compiles `egress_monitor.bpf.o` and a static `CGO_ENABLED=0` `cellblock` binary, pre-provisions `cellblock-broker` (`UID 65101`) and `cellblock-agent` (`UID 65102`), and omits `clang`/`llvm`/Go toolchains from the final image:

```bash
docker build -t cellblock-runtime:latest -f 02-containment/Dockerfile 02-containment
```

### Run with Minimal Capabilities
CellBlock requires Linux network namespace, `nftables`, UID/GID switching, and (optionally) cgroup v2 eBPF capabilities:

- `CAP_NET_ADMIN`: Create `veth` pairs, network namespaces, and `nftables` rulesets
- `CAP_SYS_ADMIN`: Mount `/proc` with `hidepid=2` and attach cgroup eBPF programs
- `CAP_SETUID`, `CAP_SETGID`: Drop agent execution to `UID 65102` / `GID 65102`
- `CAP_BPF` (or `CAP_SYS_ADMIN` on older kernels) + `/sys/fs/cgroup` mounted for cgroup v2 eBPF hooks

```bash
docker run --rm \
  --cap-drop=ALL \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_ADMIN \
  --cap-add=SETUID \
  --cap-add=SETGID \
  --cap-add=BPF \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$(pwd)/03-proof/cage.example.yml:/etc/cellblock/cage.yml:ro" \
  cellblock-runtime:latest \
  run --policy /etc/cellblock/cage.yml --local-sim --audit-log /tmp/audit.jsonl -- /bin/sh -c 'echo contained'
```

---

## Troubleshooting

- **Unprivileged WSL2 / Non-Root Fallback:** Running `cellblock run` without `CAP_NET_ADMIN` or `ip netns` privileges cannot create kernel network namespaces. Use `make test` or `./03-proof/run_attack_matrix.sh` (which automatically runs in `orchestrator-test` mode when non-root) for local verification, and run live `netns` + `--require-bpf` enforcement on Linux CI runners with cgroup v2.
- **DNS Allowlist Misses (`NXDOMAIN`):** CellBlock uses exact FQDN matching (`network.allow_domains`). Wildcard entries (`*.amazonaws.com`) and raw IPs are rejected by design; list exact service hostnames (e.g. `s3.us-east-1.amazonaws.com`).
- **STS Inline Policy Overflow (`> 2048` bytes):** Reduce redundant statements in `aws.permissions` or configure `aws.fallback_scope_profile` backed by `CELLBLOCK_FALLBACK_PROFILES`.
- **Audit Verification Failure (`exit 1`):** `cellblock verify-audit --file audit.jsonl` fails closed on any missing/reordered line, hash mismatch, or raw secret pattern (`AKIA...`, `ASIA...`, `gh[pousr]_...`, `eyJ...`, PEM headers).
