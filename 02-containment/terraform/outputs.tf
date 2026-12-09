output "broker_base_role_arn" {
  description = "ARN of the hardened cellblock-broker-base-role assumed via GitHub OIDC."
  value       = aws_iam_role.broker_base.arn
}

output "broker_boundary_policy_arn" {
  description = "ARN of the cellblock-broker-boundary IAM permission boundary policy."
  value       = aws_iam_policy.broker_boundary.arn
}

output "trusted_oidc_subs" {
  description = "Effective OIDC sub claim patterns allowed to assume cellblock-broker-base-role."
  value       = local.effective_oidc_subs
}
