provider "aws" {
  region = var.aws_region
}

data "aws_iam_openid_connect_provider" "github" {
  count = var.oidc_provider_arn == "" ? 1 : 0
  url   = "https://token.actions.githubusercontent.com"
}

locals {
  effective_oidc_provider_arn = var.oidc_provider_arn != "" ? var.oidc_provider_arn : data.aws_iam_openid_connect_provider.github[0].arn
  effective_oidc_subs = length(var.trusted_oidc_subs) > 0 ? var.trusted_oidc_subs : [
    "repo:${var.github_owner}/${var.github_repo}:ref:refs/heads/main"
  ]
}

# -----------------------------------------------------------------------------
# Defense-in-Depth Permission Boundary
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "broker_boundary" {
  statement {
    sid    = "AllowCanaryAllowedPrefixRW"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
    ]
    resources = ["arn:aws:s3:::${var.canary_bucket_name}/allowed/*"]
  }

  statement {
    sid       = "AllowCanaryAllowedPrefixList"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.canary_bucket_name}"]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["allowed/*"]
    }
  }

  statement {
    sid    = "AllowSTSCallerIdentityAndTagSession"
    effect = "Allow"
    actions = [
      "sts:GetCallerIdentity",
      "sts:TagSession",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyPrivilegeEscalationAndOrg"
    effect = "Deny"
    actions = [
      "iam:*",
      "organizations:*",
      "sts:AssumeRole",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "DenyCanarySecretPrefix"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["arn:aws:s3:::${var.canary_bucket_name}/secret/*"]
  }
}

resource "aws_iam_policy" "broker_boundary" {
  name        = "cellblock-broker-boundary"
  description = "Cryptographic permission boundary capping cellblock-broker-base-role to allowed/* S3 prefix and STS identity."
  policy      = data.aws_iam_policy_document.broker_boundary.json
}

# -----------------------------------------------------------------------------
# Hardened Base Role Assumed by cellblock-broker (UID 65101)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "broker_oidc_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.effective_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.effective_oidc_subs
    }
  }
}

resource "aws_iam_role" "broker_base" {
  name                 = "cellblock-broker-base-role"
  assume_role_policy   = data.aws_iam_policy_document.broker_oidc_trust.json
  permissions_boundary = aws_iam_policy.broker_boundary.arn
  max_session_duration = 3600
}

data "aws_iam_policy_document" "broker_base_inline" {
  statement {
    sid    = "BaseAllowedPrefixRW"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
    ]
    resources = ["arn:aws:s3:::${var.canary_bucket_name}/allowed/*"]
  }

  statement {
    sid       = "BaseAllowedPrefixList"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.canary_bucket_name}"]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["allowed/*"]
    }
  }

  statement {
    sid       = "BaseCallerIdentity"
    effect    = "Allow"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "broker_base_inline" {
  name   = "cellblock-broker-base-inline"
  role   = aws_iam_role.broker_base.id
  policy = data.aws_iam_policy_document.broker_base_inline.json
}
