locals {
  github_repo_short_name = element(split("/", var.github_repository), length(split("/", var.github_repository)) - 1)
  immutable_oidc_sub     = "repo:${var.github_owner}@${var.github_owner_id}/${local.github_repo_short_name}@${var.github_repo_id}:ref:${var.allowed_oidc_ref}"
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]

  # GitHub Actions OIDC root CA thumbprints
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
}

data "aws_iam_policy_document" "broker_oidc_trust" {
  statement {
    sid     = "GitHubActionsOIDCRepositoryPinnedTrust"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository"
      values   = [var.github_repository]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:repository_owner"
      values   = [var.github_owner]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.immutable_oidc_sub]
    }
  }
}

resource "aws_iam_role" "cellblock_broker" {
  name                 = "cellblock-broker-oidc-role"
  assume_role_policy   = data.aws_iam_policy_document.broker_oidc_trust.json
  permissions_boundary = aws_iam_policy.cellblock_boundary.arn
  max_session_duration = 3600
}

data "aws_iam_policy_document" "broker_ceiling" {
  statement {
    sid    = "BrokerAllowedPrefixObjectRW"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = ["${aws_s3_bucket.canary.arn}/allowed/*"]
  }

  statement {
    sid       = "BrokerAllowedPrefixList"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.canary.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["allowed", "allowed/*"]
    }
  }

  statement {
    sid       = "BrokerCallerIdentity"
    effect    = "Allow"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "broker_ceiling" {
  name   = "cellblock-broker-ceiling"
  role   = aws_iam_role.cellblock_broker.id
  policy = data.aws_iam_policy_document.broker_ceiling.json
}
