output "broker_role_arn" {
  description = "ARN of the hardened cellblock-broker-oidc-role assumed via GitHub OIDC."
  value       = aws_iam_role.cellblock_broker.arn
}

output "permission_boundary_arn" {
  description = "ARN of the non-bypassable IAM permission boundary policy."
  value       = aws_iam_policy.cellblock_boundary.arn
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub Actions IAM OIDC identity provider."
  value       = aws_iam_openid_connect_provider.github.arn
}

output "canary_bucket_name" {
  description = "Name of the isolated canary S3 bucket."
  value       = aws_s3_bucket.canary.bucket
}

output "canary_bucket_arn" {
  description = "ARN of the isolated canary S3 bucket."
  value       = aws_s3_bucket.canary.arn
}
