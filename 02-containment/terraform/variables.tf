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
