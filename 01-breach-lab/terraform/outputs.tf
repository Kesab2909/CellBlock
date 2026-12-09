output "uncontained_role_arn" {
  description = "ARN of the over-privileged baseline IAM role used to demonstrate uncontained agent compromise."
  value       = aws_iam_role.uncontained_agent.arn
}

output "canary_bucket_name" {
  description = "Name of the private canary S3 bucket."
  value       = aws_s3_bucket.canary.id
}

output "canary_bucket_arn" {
  description = "ARN of the private canary S3 bucket."
  value       = aws_s3_bucket.canary.arn
}

output "scope_profile_s3_prefix_rw_arn" {
  description = "ARN of the cellblock-scope-s3-prefix-rw fallback managed policy."
  value       = aws_iam_policy.scope_s3_prefix_rw.arn
}

output "scope_profile_readonly_describe_arn" {
  description = "ARN of the cellblock-scope-readonly-describe fallback managed policy."
  value       = aws_iam_policy.scope_readonly_describe.arn
}
