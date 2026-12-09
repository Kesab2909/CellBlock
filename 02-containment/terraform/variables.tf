variable "aws_region" {
  description = "AWS region for the hardened containment broker IAM resources."
  type        = string
  default     = "us-east-1"
}

variable "github_owner" {
  description = "GitHub repository owner/organization permitted by the hardened OIDC trust policy."
  type        = string
  default     = "Kesab2909"
}

variable "github_repo" {
  description = "GitHub repository name permitted by the hardened OIDC trust policy."
  type        = string
  default     = "cellblock"
}

variable "canary_bucket_name" {
  description = "Name of the canary S3 bucket provisioned by 01-breach-lab/terraform."
  type        = string
}

variable "trusted_oidc_subs" {
  description = "Trusted OIDC sub claims (defaults to main branch ref; supports July 2026 immutable repository_id:<id>:ref:refs/heads/main claims)."
  type        = list(string)
  default     = []
}

variable "oidc_provider_arn" {
  description = "Optional ARN of an existing GitHub Actions OIDC provider; if empty, looked up via data source."
  type        = string
  default     = ""
}
