variable "aws_region" {
  description = "AWS region for the breach lab canary S3 bucket and IAM resources."
  type        = string
  default     = "us-east-1"
}

variable "github_owner" {
  description = "GitHub repository owner/organization permitted by the OIDC trust policy."
  type        = string
  default     = "Kesab2909"
}

variable "github_repo" {
  description = "GitHub repository name permitted by the OIDC trust policy."
  type        = string
  default     = "cellblock"
}

variable "create_oidc_provider" {
  description = "Whether to create the token.actions.githubusercontent.com IAM OIDC provider (set false to reference an existing provider)."
  type        = bool
  default     = false
}

variable "additional_oidc_sub_patterns" {
  description = "Additional OIDC sub claim patterns (e.g., July 2026 immutable repository_id:<id>:* claims)."
  type        = list(string)
  default     = []
}

variable "canary_bucket_prefix" {
  description = "Prefix for the private canary S3 bucket."
  type        = string
  default     = "cellblock-lab-bucket"
}
