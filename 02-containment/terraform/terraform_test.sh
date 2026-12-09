#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[terraform_test] Validating Terraform configuration in ${SCRIPT_DIR}"

if command -v terraform >/dev/null 2>&1; then
  echo "[terraform_test] Running terraform fmt -check..."
  terraform -chdir="${SCRIPT_DIR}" fmt -check -diff

  if [[ ! -d "${SCRIPT_DIR}/.terraform" ]]; then
    echo "[terraform_test] Initializing Terraform (backend=false)..."
    terraform -chdir="${SCRIPT_DIR}" init -backend=false -input=false >/dev/null
  fi

  echo "[terraform_test] Running terraform validate..."
  terraform -chdir="${SCRIPT_DIR}" validate
else
  echo "[terraform_test] terraform CLI not found; skipping fmt/validate and running policy invariant checks."
fi

echo "[terraform_test] Running deterministic IAM & S3 policy invariant checks..."
python3 - "${SCRIPT_DIR}" <<'PY'
import pathlib
import re
import sys

tf_dir = pathlib.Path(sys.argv[1])

required_files = [
    "versions.tf",
    "variables.tf",
    "oidc_role.tf",
    "permission_boundary.tf",
    "canary_bucket.tf",
    "outputs.tf",
]
for name in required_files:
    path = tf_dir / name
    assert path.is_file(), f"Missing required Terraform file: {path}"

versions = (tf_dir / "versions.tf").read_text(encoding="utf-8")
variables = (tf_dir / "variables.tf").read_text(encoding="utf-8")
oidc_role = (tf_dir / "oidc_role.tf").read_text(encoding="utf-8")
boundary = (tf_dir / "permission_boundary.tf").read_text(encoding="utf-8")
canary = (tf_dir / "canary_bucket.tf").read_text(encoding="utf-8")
outputs = (tf_dir / "outputs.tf").read_text(encoding="utf-8")

# 1. versions.tf & variables.tf checks
assert '>= 1.6.0' in versions, "versions.tf must require terraform >= 1.6.0"
assert 'hashicorp/aws' in versions, "versions.tf must declare hashicorp/aws provider"

for var_name in [
    "github_owner",
    "github_repository",
    "github_owner_id",
    "github_repo_id",
    "allowed_oidc_ref",
    "aws_region",
    "environment",
    "canary_bucket_prefix",
    "allowed_bucket_arns",
]:
    assert re.search(rf'variable\s+"{var_name}"', variables), f"Missing variable {var_name}"

assert '"Kesab2909/cellblock"' in variables, "github_repository default must be Kesab2909/cellblock"
assert '"Kesab2909"' in variables, "github_owner default must be Kesab2909"

# 2. OIDC provider & role trust policy checks
assert 'resource "aws_iam_openid_connect_provider" "github"' in oidc_role
assert 'https://token.actions.githubusercontent.com' in oidc_role
assert '"sts.amazonaws.com"' in oidc_role

assert 'resource "aws_iam_role" "cellblock_broker"' in oidc_role
assert 'name                 = "cellblock-broker-oidc-role"' in oidc_role
assert 'max_session_duration = 3600' in oidc_role
assert 'permissions_boundary = aws_iam_policy.cellblock_boundary.arn' in oidc_role
assert 'resource "aws_iam_role_policy" "broker_ceiling"' in oidc_role

# Verify all 4 OIDC trust conditions use strict StringEquals with immutable numeric ID sub
trust_block_match = re.search(
    r'data\s+"aws_iam_policy_document"\s+"broker_oidc_trust"\s*\{(.*?)\n\}',
    oidc_role,
    re.DOTALL,
)
assert trust_block_match, "Missing broker_oidc_trust policy document"
trust_block = trust_block_match.group(1)
assert "StringLike" not in trust_block, "broker_oidc_trust must not use mutable StringLike wildcard OIDC trust"
assert ":*" not in trust_block, "broker_oidc_trust must not contain mutable :* OIDC sub wildcards"
assert 'repo:${var.github_owner}@${var.github_owner_id}/${local.github_repo_short_name}@${var.github_repo_id}:ref:${var.allowed_oidc_ref}' in oidc_role, (
    "oidc_role.tf must construct immutable @ numeric ID OIDC sub claim"
)

expected_conditions = [
    ("StringEquals", "token.actions.githubusercontent.com:aud", '["sts.amazonaws.com"]'),
    ("StringEquals", "token.actions.githubusercontent.com:repository", "[var.github_repository]"),
    ("StringEquals", "token.actions.githubusercontent.com:repository_owner", "[var.github_owner]"),
    ("StringEquals", "token.actions.githubusercontent.com:sub", "[local.immutable_oidc_sub]"),
]
for test_op, cond_var, cond_vals in expected_conditions:
    pattern = (
        rf'condition\s*\{{[^}}]*test\s*=\s*"{test_op}"'
        rf'[^}}]*variable\s*=\s*"{re.escape(cond_var)}"'
        rf'[^}}]*values\s*=\s*{re.escape(cond_vals)}'
    )
    assert re.search(pattern, oidc_role, re.DOTALL), (
        f"Missing or mismatched OIDC trust condition: {test_op} {cond_var} = {cond_vals}"
    )

# 3. Permission boundary checks
assert 'resource "aws_iam_policy" "cellblock_boundary"' in boundary
assert 'effect    = "Deny"' in boundary or 'effect = "Deny"' in boundary

required_denied_actions = [
    "iam:*",
    "organizations:*",
    "account:*",
    "sts:AssumeRole",
    "sts:GetFederationToken",
    "kms:DisableKey",
    "kms:ScheduleKeyDeletion",
    "s3:DeleteBucket",
    "s3:PutBucketPolicy",
]
for action in required_denied_actions:
    assert f'"{action}"' in boundary, f"Permission boundary missing Deny action: {action}"

for allowed_action in ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]:
    assert f'"{allowed_action}"' in boundary, f"Permission boundary missing Allow action: {allowed_action}"

assert "/restricted/*" in boundary, "Permission boundary should explicitly isolate /restricted/*"

# 4. Canary S3 bucket checks
assert 'resource "aws_s3_bucket" "canary"' in canary
assert 'resource "aws_s3_bucket_public_access_block" "canary"' in canary
for flag in [
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
]:
    assert re.search(rf"{flag}\s*=\s*true", canary), f"Canary bucket must set {flag} = true"

assert 'resource "aws_s3_bucket_server_side_encryption_configuration" "canary"' in canary
assert 'sse_algorithm = "AES256"' in canary
assert 'resource "aws_s3_bucket_versioning" "canary"' in canary
assert 'status = "Enabled"' in canary

# 5. Outputs checks
for out_name in [
    "broker_role_arn",
    "permission_boundary_arn",
    "oidc_provider_arn",
    "canary_bucket_name",
    "canary_bucket_arn",
]:
    assert re.search(rf'output\s+"{out_name}"', outputs), f"Missing required output: {out_name}"

print("[terraform_test] All Terraform structural and policy invariant checks passed.")
PY
