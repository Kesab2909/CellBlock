locals {
  effective_bucket_arns         = length(var.allowed_bucket_arns) > 0 ? var.allowed_bucket_arns : [aws_s3_bucket.canary.arn]
  effective_allowed_object_arns = [for arn in local.effective_bucket_arns : "${arn}/allowed/*"]
  effective_restricted_arns     = [for arn in local.effective_bucket_arns : "${arn}/restricted/*"]
}

data "aws_iam_policy_document" "cellblock_boundary" {
  # Explicit Deny prevents privilege escalation or boundary tampering even if
  # an overly broad identity policy were ever attached to the broker role.
  statement {
    sid    = "DenyPrivilegeEscalationAndTampering"
    effect = "Deny"
    actions = [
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
    resources = ["*"]
  }

  # Explicit Deny on restricted/ prefix for Attack 4 containment defense-in-depth.
  statement {
    sid       = "DenyRestrictedPrefix"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = local.effective_restricted_arns
  }

  # Bounded data-plane S3 object operations; further narrowed at runtime by the
  # broker's STS AssumeRoleWithWebIdentity inline session Policy.
  statement {
    sid    = "AllowBoundedS3ObjectDataPlane"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = local.effective_allowed_object_arns
  }

  statement {
    sid       = "AllowBoundedS3ListBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = local.effective_bucket_arns

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["allowed", "allowed/*"]
    }
  }

  statement {
    sid    = "AllowSTSSessionVerification"
    effect = "Allow"
    actions = [
      "sts:GetCallerIdentity",
      "sts:TagSession",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "cellblock_boundary" {
  name        = "cellblock-permission-boundary"
  description = "Non-bypassable IAM permission boundary preventing privilege escalation and bounding S3 data-plane access."
  policy      = data.aws_iam_policy_document.cellblock_boundary.json
}
