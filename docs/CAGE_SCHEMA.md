# CellBlock `cage.yml` Schema & STS Policy Compaction Specification (`version: "1"`)

This document is the normative contract for `.github/cage.yml`. `cellblock` enforces strict fail-closed validation (`yaml.Decoder.KnownFields(true)`): any unknown YAML field, missing required section, invalid AWS ARN syntax, or out-of-bounds parameter aborts execution before `uid agent` (`65102`) is launched.

---

## 1. Annotated Reference `cage.yml` (`version: "1"`)

```yaml
version: "1"

task:
  # Logical task identifier; must match ^[a-zA-Z0-9+=,.@-]{1,32}$
  name: "issue-triage"

  # Hard local watchdog timeout enforced by cellblock in range [60, 900].
  # Note: AWS STS AssumeRoleWithWebIdentity enforces a minimum DurationSeconds
  # of 900 at the API layer; cellblock always requests DurationSeconds=900
  # from STS and enforces a strict local process/session kill at max_duration_seconds.
  max_duration_seconds: 300

  # Writable scratch directory inside the agent mount namespace.
  # Must reside under /tmp/ or /var/tmp/ (never inside $GITHUB_WORKSPACE).
  scratch_dir: "/tmp/cellblock-work"

aws:
  # Valid AWS region string
  region: "us-east-1"

  # Prefix for sts:RoleSessionName -> <prefix>-<repo>-<run_id>-<task>
  # Sanitized and truncated to AWS STS's [\w+=,.@-]{2,64} limit.
  session_name_prefix: "gh"

  # Optional logical profile key mapping to a pre-built IAM managed policy ARN
  # (e.g., "s3-prefix-rw", "readonly-describe"), used ONLY if compacted inline
  # JSON exceeds the 2,048-character AWS STS Policy parameter limit.
  fallback_scope_profile: "s3-prefix-rw"

  permissions:
    - effect: "Allow" # Only "Allow" is permitted; STS session policies are default-deny intersection.
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::cellblock-artifacts-${repo}/${run_id}/*"
      conditions:
        StringEquals:
          "s3:prefix": "${run_id}/"

network:
  # Exact lowercase FQDNs only; wildcards (e.g., *.example.com) are forbidden
  # to prevent subdomain DNS tunneling and overly broad CDN egress.
  allow_domains:
    - "api.anthropic.com"
    - "s3.us-east-1.amazonaws.com"

  # Per-second token-bucket rate limit enforced by the broker DNS stub [1, 100].
  dns_rate_limit_per_sec: 10

  # Disables IPv6 inside netns cb_<run_id> (default: true).
  # Setting false emits a loud security warning.
  block_ipv6: true

github:
  # Whether the agent may post comments via POST http://10.200.1.1:8080/github/comment.
  allow_comment: false

  # Enforces regex + Shannon entropy secret redaction/blocking on comments.
  # Must be true whenever allow_comment is true.
  redact_secrets: true
```

### STS `DurationSeconds: 900` vs. `task.max_duration_seconds`

AWS STS `AssumeRoleWithWebIdentity` rejects any `DurationSeconds` value below `900` seconds (15 minutes). Accordingly:
- `cellblock-broker` always passes `DurationSeconds: 900` to `sts:AssumeRoleWithWebIdentity`.
- `cellblock launch` enforces `task.max_duration_seconds` (valid range `[60, 900]`) as a hard local watchdog timer, sending `SIGKILL` to the agent cgroup and tearing down `netns` `cb_<run_id>` if the task exceeds `max_duration_seconds`.
- Any `max_duration_seconds > 900` is rejected at policy compile time.

---

## 2. Field-by-Field Validation & Fail-Closed Rules

| YAML Path | Go Type | Required | Default | Validation Regex / Bounds | Failure Condition (Fail-Closed) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `version` | `string` | Yes | — | Exact `"1"` | Missing or `!= "1"` |
| `task` | `struct` | Yes | — | Non-empty struct | Missing `task` section |
| `task.name` | `string` | Yes | — | `^[a-zA-Z0-9+=,.@-]{1,32}$` | Empty, `> 32` chars, or invalid chars |
| `task.max_duration_seconds` | `int` | Yes | — | `[60, 900]` | `< 60` or `> 900` |
| `task.scratch_dir` | `string` | No | `"/tmp/cellblock-work"` | Clean path under `/tmp/` or `/var/tmp/` | Path traversal (`..`), outside `/tmp/` & `/var/tmp/`, or inside `$GITHUB_WORKSPACE` |
| `aws` | `struct` | Yes | — | Non-empty struct | Missing `aws` section |
| `aws.region` | `string` | Yes | — | `^[a-z]{2}(-[a-z]+)+-\d+$` | Empty or malformed AWS region |
| `aws.session_name_prefix` | `string` | No | `"gh"` | `^[a-zA-Z0-9+=,.@-]{1,16}$` | Invalid STS session name characters or `> 16` chars |
| `aws.fallback_scope_profile` | `string` | No | `""` | Must exist in trusted profile registry if non-empty | Unknown profile key |
| `aws.permissions` | `[]Statement` | Yes | — | `len >= 1` | Empty slice |
| `aws.permissions[].effect` | `string` | Yes | — | Exact `"Allow"` | `"Deny"` or any value `!= "Allow"` |
| `aws.permissions[].actions` | `[]string` | Yes | — | `len >= 1`; each `^[a-z0-9-]+:([A-Za-z0-9]+|\*)$` | Empty slice or malformed `service:Action` |
| `aws.permissions[].resources` | `[]string` | Yes | — | `len >= 1`; valid `arn:aws:...` after interpolation | Empty slice, invalid ARN syntax, or unexpanded/unknown `${var}` |
| `aws.permissions[].conditions` | `map[string]map[string]any` | No | `nil` | Valid IAM operator keys | Unknown `${var}` in condition values |
| `network` | `struct` | Yes | — | Non-empty struct | Missing `network` section |
| `network.allow_domains` | `[]string` | Yes | — | Exact lowercase FQDN `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$` | Wildcard (`*`), uppercase, IP literal, port, scheme, or trailing dot |
| `network.dns_rate_limit_per_sec` | `int` | No | `10` | `[1, 100]` | `< 1` or `> 100` |
| `network.block_ipv6` | `bool` | No | `true` | `true` recommended | `false` logs a loud security warning |
| `github` | `struct` | No | `{false, true}` | Struct | Unknown fields |
| `github.allow_comment` | `bool` | No | `false` | Boolean | Invalid type |
| `github.redact_secrets` | `bool` | No | `true` | Must be `true` if `allow_comment: true` | `allow_comment: true` with `redact_secrets: false` |
| *(any unknown key)* | — | Forbidden | — | `KnownFields(true)` | Immediate YAML decode error |

---

## 3. Template Variable Interpolation & Sanitization Contract

Only two template variables are supported inside `aws.permissions[].resources` and `aws.permissions[].conditions` string values: `${repo}` and `${run_id}`.

1. **Strict Allowlist Sanitization:** Before substitution, every character in `${repo}` and `${run_id}` outside `[a-zA-Z0-9._-]` is stripped (removing `*`, `?`, `$`, `"`, `\`, `/`, and all whitespace).
   - For example, `Kesab2909/cellblock` becomes `Kesab2909cellblock` (or `Kesab2909-cellblock` when normalized for session names), and an adversarial `${repo}` like `evil/../../secret*` has `/`, `*`, and `?` stripped.
2. **Path Traversal Guard:** After character stripping, if the sanitized value contains `..` (e.g., `..` or `foo..bar`), compilation **rejects** the input with a validation error so `${repo}` can never traverse S3 key prefixes (`allowed/../../secret/*`).
3. **Unknown Variable Rejection:** Any `${...}` token other than `${repo}` or `${run_id}` MUST trigger a compile-time error (`ErrUnknownTemplateVar`) rather than passing through unexpanded.
4. **Wildcard Injection Prevention:** Because `*`, `?`, `$`, `"`, `\`, and whitespace are stripped prior to substitution, an untrusted repository name or run ID can never widen an IAM `Resource` or `Condition` pattern (e.g., `allowed/${repo}/*` can never expand into `allowed/../*` or `allowed/*`).

---

## 4. AWS STS 2,048-Character Policy Compiler Algorithm

AWS STS `AssumeRoleWithWebIdentity` enforces a strict **2,048-character** plaintext limit on the `Policy` inline session policy parameter. `02-containment/policy/compiler.go` implements a deterministic 4-step pipeline:

1. **Canonicalize & Interpolate:**
   - Sanitize `${repo}` and `${run_id}` (applying the `[a-zA-Z0-9._-]` filter and `..` traversal guard) and expand all template variables.
   - Lowercase the service prefix of every `Action` string (e.g., `S3:GetObject` $\rightarrow$ `s3:GetObject`).
   - Normalize `Effect` to `"Allow"` (rejecting `"Deny"`).
2. **Statement Collapsing & Deduplication:**
   - Group statements that share the exact same canonical `(Effect, sorted Resource list, canonical Condition JSON)` key.
   - Merge `Action` slices within each group, deduplicate identical actions and resources, and sort both `Action` and `Resource` slices lexicographically.
3. **Zero-Whitespace JSON Serialization:**
   - Serialize the compacted IAM policy (`{"Version":"2012-10-17","Statement":[...]}`) using `json.Marshal` with zero indentation or extraneous whitespace.
4. **2,048-Character Boundary & Fallback Decision Tree:**
   - **Case A (`len(json) <= 2048`):** Attach the compacted JSON directly as the inline `Policy` parameter to `AssumeRoleWithWebIdentity`.
   - **Case B (`len(json) > 2048` and `aws.fallback_scope_profile != ""`):** Look up the pre-built managed policy ARN in the trusted profile registry and attach it via `PolicyArns` (validating that the managed policy is strictly narrower than or equal to the base IAM role).
   - **Case C (`len(json) > 2048` and `aws.fallback_scope_profile == ""`):** Return `ErrPolicyExceedsSTSLimit` and **abort execution immediately with a non-zero exit code**. `cellblock` never falls back to an unrestricted STS session.

---

## 5. Worked Byte-Budget Example

### Before Compaction (Multi-Statement Pretty-Printed YAML $\rightarrow$ Uncompacted JSON, ~620 bytes)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::cellblock-artifacts-Kesab2909cellblock/123456789/*"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject"],
      "Resource": ["arn:aws:s3:::cellblock-artifacts-Kesab2909cellblock/123456789/*"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::cellblock-artifacts-Kesab2909cellblock"]
    }
  ]
}
```

### After Compaction (Deduplicated, Collapsed, Zero-Whitespace JSON, 283 bytes)

```json
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::cellblock-artifacts-Kesab2909cellblock/123456789/*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::cellblock-artifacts-Kesab2909cellblock"}]}
```

- Statements 1 and 2 shared the identical `(Effect, Resource, Condition)` key and were collapsed into a single statement with deduplicated, sorted actions `["s3:GetObject","s3:PutObject"]`.
- Single-element `Action` and `Resource` arrays can be emitted as scalar strings (or compact arrays), bringing the payload from ~620 bytes down to **283 bytes**—well within the **2,048-character** STS limit.

### Deterministic `RoleSessionName` Derivation

Given:
- `session_name_prefix`: `"gh"`
- `repo`: `"Kesab2909/cellblock"` (sanitized to `"Kesab2909-cellblock"`)
- `run_id`: `"123456789"`
- `task.name`: `"issue-triage"`

The derived `RoleSessionName` is:
```text
gh-Kesab2909-cellblock-123456789-issue-triage
```
Length: `45` characters (within AWS STS's `[\w+=,.@-]{2,64}` limit; longer names are deterministically truncated to `64` characters).
