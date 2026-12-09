variable "aws_region" {
  description = "AWS region for CellBlock containment IAM and canary S3 resources."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment tag for CellBlock containment resources."
  type        = string
  default     = "containment"
}

variable "github_owner" {
  description = "GitHub repository owner/organization pinned in the OIDC trust policy."
  type        = string
  default     = "Kesab2909"
}

variable "github_repository" {
  description = "Full GitHub repository (owner/name) pinned in the OIDC trust policy."
  type        = string
  default     = "Kesab2909/cellblock"
}

variable "github_owner_id" {
  description = "Immutable numeric GitHub owner/organization ID for July 2026 OIDC sub claim pinning."
  type        = string
  default     = "123456789"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "github_owner_id must be a numeric GitHub owner ID."
  }
}

variable "github_repo_id" {
  description = "Immutable numeric GitHub repository ID for July 2026 OIDC sub claim pinning."
  type        = string
  default     = "987654321"

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repo_id))
    error_message = "github_repo_id must be a numeric GitHub repository ID."
  }
}

variable "allowed_oidc_ref" {
  description = "Exact Git ref permitted to assume the broker OIDC role."
  type        = string
  default     = "refs/heads/main"

  validation {
    condition     = can(regex("^refs/(heads|tags)/[A-Za-z0-9._/-]+$", var.allowed_oidc_ref))
    error_message = "allowed_oidc_ref must be a valid refs/heads/* or refs/tags/* Git ref."
  }
}

variable "canary_bucket_prefix" {
  description = "Prefix for the canary S3 bucket isolating allowed/ and restricted/ data."
  type        = string
  default     = "cellblock-canary"
}

variable "allowed_bucket_arns" {
  description = "Optional list of S3 bucket ARNs permitted by the IAM permission boundary; defaults to the provisioned canary bucket."
  type        = list(string)
  default     = []
}
